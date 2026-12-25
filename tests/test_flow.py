"""Whole flows (detect, approve, repair, accept) in a small fake world, in milliseconds.

The fake Terraform has the same dangerous habit as the real one: when it applies something, it
saves every current value in its state, also the bad values that the code does not describe.
"""
import json
from copy import deepcopy

import pytest

from driftguard import cli, detector, inventory, soar
from driftguard import repair as repair_module
from driftguard.detector import CLEAN, DRIFT, LAB_DOWN, NOT_DEPLOYED, check
from driftguard.incidents import Incidents
from driftguard.repair import accept, deploy, repair
from driftguard.settings import DriftGuardError
from driftguard.terraform import Terraform

SAFE = [{"protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_blocks": ["10.20.0.0/24"]}]
OPEN = [*SAFE, {"protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_blocks": ["0.0.0.0/0"]}]
COPY = [{"role": "somebody", "rules": [{"id": "copy-everything"}]}]
GROUP, BUCKET = "aws_security_group.admin", "aws_s3_bucket.reports"


class World:
    """code = what the files say, cloud = what is real, state = what Terraform remembers."""

    def __init__(self):
        self.code = {GROUP: {"id": "sg-1", "ingress": SAFE}, BUCKET: {"bucket": "reports"}}
        self.cloud, self.state, self.network, self.planned = {}, {}, "vpc-default-1", {}

    # -------------------------------------------- the part that looks like Terraform
    def init(self): pass

    def resources(self):
        return {address: {"type": address.split(".")[0], "values": values} for address, values in deepcopy(self.state).items()}

    def plan(self, name, *options):
        targets = [option.split("=", 1)[1] for option in options if option.startswith("-target=")]
        if "-refresh-only" in options:
            entries, key = self.compare(self.state, self.cloud), "resource_drift"
        else:
            wanted = {address: {**self.cloud.get(address, {}), **values} for address, values in self.code.items()}
            entries, key = self.compare(self.cloud, wanted), "resource_changes"
            entries = [entry for entry in entries if not targets or entry["address"] in targets]
        self.planned[name] = {key: entries, "planned_values": {}, "refresh": "-refresh-only" in options}
        return bool(entries), name

    @staticmethod
    def compare(before, after):
        return [{"address": address, "type": address.split(".")[0], "change": {
            "before": deepcopy(before.get(address)), "after": deepcopy(after.get(address)),
            "actions": ["update"] if address in before and address in after else ["create"] if address in after else ["delete"]}}
            for address in sorted({*before, *after}) if before.get(address) != after.get(address)]

    def show(self, name):
        return self.planned[str(name).rpartition("/")[2].removesuffix(".tfplan")]

    def apply(self, name):
        if not self.show(name)["refresh"]:
            for entry in self.show(name)["resource_changes"]:
                self.cloud[entry["address"]] = deepcopy(entry["change"]["after"])
        self.state = deepcopy(self.cloud)  # good and bad values together

    # -------------------------------------------- the part that looks like the cloud
    def real(self, settings):
        found = {"default network": {self.network: {}}, "aws_vpc": {}, "aws_security_group": {}, "aws_s3_bucket": {}, "aws_iam_role": {}}
        for address, values in self.cloud.items():
            kind = address.split(".")[0]
            found[kind][values[inventory.NAME_IN_STATE[kind]]] = {"name": address, "ingress": values.get("ingress", [])}
        return found


@pytest.fixture
def world(settings, monkeypatch):
    world = World()
    world.plans = __import__("pathlib").PurePosixPath("plans")
    settings.data.mkdir(parents=True)
    for module in (detector, repair_module):
        monkeypatch.setattr(module, "Terraform", lambda settings: world)
        monkeypatch.setattr(module, "emulator_answers", lambda settings: True)
        monkeypatch.setattr(module, "real_resources", world.real)
    monkeypatch.setattr(repair_module, "scan_plan", lambda *args: [])
    monkeypatch.setattr("driftguard.terraform.Terraform", lambda settings: world)
    monkeypatch.setattr(soar, "send_alert", lambda settings, incident: {
        "engine": "test", "ticket": "T-1", "decision": "approval_required", "priority": "P1", "text": "x"})
    return world


@pytest.fixture
def lab(world, settings):
    assert check(settings).status == NOT_DEPLOYED
    deploy(settings)
    assert check(settings).status == CLEAN
    return world


def detect(settings):
    return cli.run_check(settings)[0]


def approve_and_repair(settings, identity):
    Incidents(settings).approve(identity, "Saif")
    return repair(settings, identity)


def test_the_story(lab, settings):
    lab.cloud[GROUP]["ingress"] = OPEN
    assert (detect(settings).status, detect(settings).severity) == (DRIFT, "critical")
    assert len(Incidents(settings).all()) == 1
    assert approve_and_repair(settings, "INC-0001")["status"] == "repaired"
    assert lab.cloud[GROUP]["ingress"] == SAFE
    assert detect(settings).status == CLEAN


def test_what_terraform_cannot_repair_is_never_forgotten(lab, settings):
    """Found by the review: a second change made DriftGuard forget the first one, and say "clean"."""
    lab.cloud[GROUP]["ingress"], lab.cloud[BUCKET]["replication_configuration"] = OPEN, COPY
    detect(settings)
    assert approve_and_repair(settings, "INC-0001")["status"] == "needs manual work"
    assert lab.state[BUCKET]["replication_configuration"] == COPY  # Terraform now believes that the copy is normal
    lab.cloud[GROUP]["ingress"] = OPEN                               # a new change replaces the incident
    assert detect(settings).status == DRIFT
    for _ in range(3):
        lab.cloud[GROUP]["ingress"] = SAFE
        result = detect(settings)
        assert result.status == DRIFT and [f["rule"] for f in result.findings] == ["DG-S3-06"]
    lab.cloud[BUCKET].pop("replication_configuration")               # a human stops the copy
    assert detect(settings).status == CLEAN
    assert Incidents(settings).open() == [] and detect(settings).status == CLEAN


def test_accept_keeps_the_change_until_the_code_follows(lab, settings):
    lab.cloud[GROUP]["ingress"] = OPEN
    detect(settings)
    incident = accept(settings, "INC-0001", "Saif", "temporary test server")
    assert incident["status"].startswith("accepted") and incident["approval"]["reason"] == "temporary test server"
    assert lab.cloud[GROUP]["ingress"] == OPEN
    assert detect(settings).status == NOT_DEPLOYED  # the code is still different
    lab.code[GROUP]["ingress"] = OPEN
    assert detect(settings).status == CLEAN


def test_accept_refuses_another_change_or_an_unknown_resource(lab, settings):
    lab.cloud[GROUP]["ingress"] = OPEN
    detect(settings)
    lab.cloud[BUCKET]["replication_configuration"] = COPY
    with pytest.raises(DriftGuardError, match="not the one of this incident"):
        accept(settings, "INC-0001", "Saif", "x")
    lab.cloud["aws_security_group.quick"] = {"id": "sg-9", "ingress": OPEN}
    lab.state["aws_security_group.quick"] = lab.cloud["aws_security_group.quick"]
    del lab.state["aws_security_group.quick"]
    detect(settings)
    with pytest.raises(DriftGuardError, match="is not in the code"):
        accept(settings, Incidents(settings).open()[0]["id"], "Saif", "x")


def test_a_restart_is_one_message_but_a_deletion_is_an_alert(lab, settings):
    lab.cloud.clear()
    result = check(settings)  # same emulator: somebody deleted everything
    assert result.status == DRIFT and {finding["rule"] for finding in result.findings} == {"DG-ANY-01"}
    lab.network = "vpc-default-2"  # the emulator started again
    assert (check(settings).status, check(settings).restarted) == (LAB_DOWN, True)


def test_no_answer_from_the_cloud(settings, monkeypatch, world):
    monkeypatch.setattr(detector, "emulator_answers", lambda settings: False)
    assert check(settings).status == LAB_DOWN
    with pytest.raises(DriftGuardError, match="lab up"):
        deploy(settings)


def test_an_alert_that_fails_is_sent_again(lab, settings, monkeypatch):
    def fail(settings, incident):
        raise DriftGuardError("n8n does not answer")
    good = soar.send_alert
    monkeypatch.setattr(soar, "send_alert", fail)
    lab.cloud[GROUP]["ingress"] = OPEN
    detect(settings)
    assert Incidents(settings).get("INC-0001")["ticket"] == {"error": "n8n does not answer"}
    monkeypatch.setattr(soar, "send_alert", good)
    detect(settings)
    assert Incidents(settings).get("INC-0001")["ticket"]["ticket"] == "T-1"


def test_watch_survives_any_error(settings, monkeypatch, capsys):
    monkeypatch.setattr(cli, "run_check", lambda settings: 1 / 0)
    monkeypatch.setattr(cli.time, "sleep", lambda seconds: None)
    settings.data.mkdir(parents=True)
    assert cli.command_watch(cli.build_parser().parse_args(["watch", "--every", "1s", "--count", "2"]), settings) == 2
    assert capsys.readouterr().out.count("ERROR  division by zero") == 2


def test_addresses_with_count_for_each_and_modules(settings):
    settings.data.mkdir(parents=True)
    terraform = Terraform(settings)
    terraform.state_file.write_text(json.dumps({"resources": [
        {"mode": "managed", "type": "aws_vpc", "name": "a", "instances": [{"index_key": 0, "attributes": {}}, {"index_key": 1, "attributes": {}}]},
        {"mode": "managed", "type": "aws_vpc", "name": "b", "module": "module.net", "instances": [{"index_key": "x", "attributes": {}}]},
        {"mode": "data", "type": "aws_vpc", "name": "c", "instances": [{"attributes": {}}]}]}), "utf-8")
    assert list(terraform.resources()) == ["aws_vpc.a[0]", "aws_vpc.a[1]", 'module.net.aws_vpc.b["x"]']

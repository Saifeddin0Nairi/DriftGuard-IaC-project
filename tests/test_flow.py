"""Whole flows (detect, approve, repair, accept, deploy) in a small fake world, in milliseconds.

The fake Terraform has the dangerous habits of the real one. When it applies something, it saves
every current value in its state, also the bad values that the code does not describe. It does so
even when the apply fails. It does not know anything that it did not create.
"""
import json
from copy import deepcopy
from pathlib import PurePosixPath

import pytest

from driftguard import cli, detector, inventory, soar
from driftguard import deploy as deploy_module
from driftguard import repair as repair_module
from driftguard.deploy import deploy
from driftguard.detector import CLEAN, DRIFT, LAB_DOWN, NOT_DEPLOYED, check
from driftguard.events import read_events
from driftguard.incidents import Incidents
from driftguard.repair import accept, repair
from driftguard.settings import DriftGuardError
from driftguard.terraform import Terraform

SAFE = [{"protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_blocks": ["10.20.0.0/24"]}]
OPEN = [*SAFE, {"protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_blocks": ["0.0.0.0/0"]}]
WIDER = [*SAFE, {"protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_blocks": ["10.30.0.0/24"]}]
COPY = [{"role": "somebody", "rules": [{"id": "copy-everything"}]}]
GROUP, BUCKET, ROLE = "aws_security_group.admin", "aws_s3_bucket.reports", "aws_iam_role.reader"
POLICY, NAMES = "aws_iam_role_policy.read", "aws_iam_role_policies_exclusive.reader"


def policy(action, resource="*"):
    return json.dumps({"Statement": [{"Effect": "Allow", "Action": action, "Resource": resource}]})


class World:
    """code = what the files say, cloud = what is real, state = what Terraform remembers."""

    def __init__(self):
        self.code = {GROUP: {"id": "sg-1", "ingress": SAFE}, BUCKET: {"bucket": "reports"}}
        self.cloud, self.state, self.network, self.planned = {}, {}, "vpc-default-1", {}
        self.applied = 0
        self.fail = ""              # name of the plan whose apply stops in the middle
        self.during = lambda: None  # what somebody does while Terraform is working
        self.fill = lambda: None    # what AWS adds by itself after a creation

    # -------------------------------------------- the part that looks like Terraform
    def init(self): pass

    def needs(self): return {}

    def resources(self):
        return {address: {"type": address.split(".")[0], "values": values} for address, values in deepcopy(self.state).items()}

    def refreshed(self, targets):
        """Only the targets are looked at. What does not exist any more disappears."""
        return {address: deepcopy(values if targets and address not in targets else self.cloud[address])
                for address, values in self.state.items() if address in self.cloud or (targets and address not in targets)}

    def plan(self, name, *options):
        targets = [option.split("=", 1)[1] for option in options if option.startswith("-target=")]
        prior, refresh = self.refreshed(targets), "-refresh-only" in options
        if refresh:
            entries, key = self.compare(self.state, prior), "resource_drift"
        else:
            wanted = {address: {**prior.get(address, {}), **values} for address, values in self.code.items()}
            entries, key = self.compare(prior, wanted), "resource_changes"
            entries = [entry for entry in entries if not targets or entry["address"] in targets]
        self.planned[name] = {key: entries, "planned_values": {}, "refresh": refresh, "prior": prior, "name": name}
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
        plan = self.show(name)
        self.applied += 1
        self.state = deepcopy(plan["prior"])  # good and bad values together
        if plan["refresh"]:
            return
        if self.fail == plan["name"]:
            raise DriftGuardError("terraform apply failed:\nthe connection was lost")
        for entry in plan["resource_changes"]:
            address, after = entry["address"], entry["change"]["after"]
            if after is None:
                self.cloud.pop(address), self.state.pop(address, None)
            else:
                self.cloud[address], self.state[address] = deepcopy(after), deepcopy(after)
        self.fill()
        self.during()

    # -------------------------------------------- the part that looks like the cloud
    def real(self, settings, state=None):
        found = {"default network": {self.network: {}}, **{kind: {} for kind in inventory.NAME_IN_STATE}}
        for address, values in self.cloud.items():
            kind = address.split(".")[0]
            if kind in found:
                found[kind][values[inventory.NAME_IN_STATE[kind]]] = {"name": address, "ingress": values.get("ingress", [])}
        return found


@pytest.fixture
def world(settings, monkeypatch):
    world = World()
    world.plans = PurePosixPath("plans")
    world.sent = []
    settings.data.mkdir(parents=True)
    for module in (detector, deploy_module, repair_module):
        monkeypatch.setattr(module, "Terraform", lambda settings: world)
    for module in (detector, deploy_module):
        monkeypatch.setattr(module, "emulator_answers", lambda settings: True)
        monkeypatch.setattr(module, "real_resources", world.real)
    monkeypatch.setattr(deploy_module, "scan_plan", lambda *args: [])
    monkeypatch.setattr("driftguard.terraform.Terraform", lambda settings: world)

    def send(settings, incident):
        world.sent.append((incident["id"], [finding["change"] for finding in incident["findings"]]))
        return {"engine": "test", "ticket": "T-1", "decision": "approval_required", "priority": "P1", "text": "x"}
    monkeypatch.setattr(soar, "send_alert", send)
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


def actions(settings):
    return [event["event.action"] for event in read_events(settings)]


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


# ---------------------------------------------------------------- found by the second review

def test_a_change_during_the_repair_gets_its_own_alert_and_approval(lab, settings):
    """Before, it was stored in the old incident as "Terraform cannot restore": no alert, and no way to approve it."""
    lab.cloud[GROUP]["ingress"] = OPEN
    detect(settings)
    lab.during = lambda: lab.cloud[BUCKET].update(tags={"owner": "somebody else"})
    incident = approve_and_repair(settings, "INC-0001")
    lab.during = lambda: None
    assert incident["status"] == "repaired" and "INC-0002" in incident["history"][-1]["note"]
    assert [name for name, _ in lab.sent] == ["INC-0001", "INC-0002"]
    assert approve_and_repair(settings, "INC-0002")["status"] in ("repaired", "needs manual work")


def test_the_same_port_opened_again_during_the_repair(lab, settings):
    lab.cloud[GROUP]["ingress"] = OPEN
    detect(settings)
    lab.during = lambda: lab.cloud[GROUP].update(ingress=OPEN)
    approve_and_repair(settings, "INC-0001")
    lab.during = lambda: None
    assert len(lab.sent) == 2 and detect(settings).status == DRIFT
    assert approve_and_repair(settings, "INC-0002")["status"] == "repaired" and lab.cloud[GROUP]["ingress"] == SAFE


def test_no_answer_after_the_repair_is_not_a_success(lab, settings, monkeypatch):
    lab.cloud[GROUP]["ingress"], lab.cloud[BUCKET]["replication_configuration"] = OPEN, COPY
    detect(settings)
    answers = []
    lab.during = lambda: answers.append("no")
    monkeypatch.setattr(detector, "emulator_answers", lambda settings: not answers)
    with pytest.raises(DriftGuardError, match="NOT VERIFIED"):
        approve_and_repair(settings, "INC-0001")
    assert Incidents(settings).get("INC-0001")["status"] == "approved"
    answers.clear()
    lab.during = lambda: None
    result = detect(settings)  # the copy that Terraform cannot undo is still known
    assert result.status == DRIFT and [f["rule"] for f in result.findings] == ["DG-S3-06"]


def test_a_repair_while_other_code_waits(lab, settings):
    lab.cloud[GROUP]["ingress"] = OPEN
    lab.code[BUCKET] = {**lab.code[BUCKET], "tags": {"new": "code"}}
    detect(settings)
    incident = approve_and_repair(settings, "INC-0001")
    assert incident["status"] == "repaired" and "not clean" in incident["history"][-1]["note"]
    assert detect(settings).status == NOT_DEPLOYED


def test_a_failed_repair_never_closes_the_incident(lab, settings):
    """Terraform forgets a deleted resource when its apply fails. DriftGuard may not."""
    del lab.cloud[GROUP]
    assert detect(settings).status == DRIFT
    lab.fail = "repair"
    with pytest.raises(DriftGuardError, match="apply failed"):
        approve_and_repair(settings, "INC-0001")
    lab.fail = ""
    assert GROUP not in lab.state
    result = detect(settings)
    assert result.status == DRIFT and result.findings[0]["change"] == "the whole resource was deleted"
    assert repair(settings, "INC-0001")["status"] == "repaired" and lab.cloud[GROUP]["ingress"] == SAFE


def with_a_role(world):
    """A role whose policy is a resource of its own. AWS shows the policy in the role too."""
    world.code.update({ROLE: {"name": "reader"}, POLICY: {"name": "read", "role": "reader", "policy": policy("s3:GetObject")},
                       NAMES: {"role_name": "reader", "policy_names": ["read"]}})

    def fill():
        if ROLE in world.cloud:
            world.cloud[ROLE]["inline_policy"] = [{"name": "read", "policy": world.cloud[POLICY]["policy"]}] if POLICY in world.cloud else []
    world.fill = fill


def test_a_deleted_role_comes_back(world, settings):
    """The values that AWS fills in after the creation are not a new manual change."""
    with_a_role(world)
    deploy(settings)
    assert detect(settings).status == CLEAN
    for address in (ROLE, POLICY, NAMES):
        del world.cloud[address]
    detect(settings)
    assert approve_and_repair(settings, "INC-0001")["status"] == "repaired"
    assert detect(settings).status == CLEAN and deploy(settings) == []


def test_the_content_of_a_hidden_policy_is_shown_and_approved(world, settings):
    """Before, only the name was shown. The rights could grow after the alert, and "accept" saved them."""
    with_a_role(world)
    deploy(settings)
    small = {"name": "helper", "policy": policy("s3:ListBucket")}
    world.cloud[ROLE]["inline_policy"].append(small)
    world.cloud[NAMES]["policy_names"] = ["read", "helper"]
    assert "s3:ListBucket" in detect(settings).findings[0]["change"]
    small["policy"] = policy(["iam:CreateAccessKey", "ec2:*"])
    with pytest.raises(DriftGuardError, match="not the one of this incident"):
        accept(settings, "INC-0001", "Saif", "x")
    assert "iam:CreateAccessKey" in detect(settings).findings[0]["change"] and len(world.sent) == 2


def test_manual_work_that_is_finished_while_code_waits(lab, settings):
    lab.cloud[BUCKET]["replication_configuration"] = COPY
    detect(settings)
    assert approve_and_repair(settings, "INC-0001")["status"] == "needs manual work"
    lab.code[GROUP] = {**lab.code[GROUP], "ingress": WIDER}
    detect(settings)
    lab.cloud[BUCKET].pop("replication_configuration")  # the human did it, but the lab is not clean: code waits
    assert detect(settings).status == NOT_DEPLOYED
    assert detect(settings).status == NOT_DEPLOYED and Incidents(settings).open() == []
    assert deploy(settings) == [GROUP] and detect(settings).status == CLEAN


def test_an_old_incident_does_not_disturb_the_check_after_a_deployment(lab, settings):
    lab.cloud[GROUP]["ingress"] = WIDER
    detect(settings)
    lab.cloud[GROUP]["ingress"] = SAFE              # undone by hand, and no check sees it
    lab.code[GROUP] = {**lab.code[GROUP], "ingress": WIDER}
    assert deploy(settings) == [GROUP]
    assert detect(settings).status == CLEAN and Incidents(settings).open() == []


def test_an_old_incident_does_not_hide_a_new_change(lab, settings):
    public = [*SAFE, {"protocol": "tcp", "from_port": 8080, "to_port": 8080, "cidr_blocks": ["0.0.0.0/0"]}]
    lab.code[GROUP] = {**lab.code[GROUP], "ingress": public}
    deploy(settings)
    lab.cloud[GROUP]["ingress"] = [*public, OPEN[1]]
    detect(settings)                                # an incident whose old value contains port 8080
    lab.cloud[GROUP]["ingress"] = public
    lab.code[GROUP] = {**lab.code[GROUP], "ingress": SAFE}
    deploy(settings)
    lab.cloud[GROUP]["ingress"] = public            # somebody opens 8080 again by hand
    assert detect(settings).status == DRIFT and len(lab.sent) == 2


def test_a_deployment_does_not_undo_an_accepted_change(lab, settings):
    lab.cloud[GROUP]["ingress"] = WIDER
    detect(settings)
    accept(settings, "INC-0001", "Saif", "second office")
    with pytest.raises(DriftGuardError, match="kept by Saif: second office"):
        deploy(settings)
    assert lab.cloud[GROUP]["ingress"] == WIDER and actions(settings)[-1] == "deploy-refused"
    assert deploy(settings, undo_accepted=True) == [GROUP]
    assert Incidents(settings).get("INC-0001")["status"] == "accepted, then undone by a deployment"


def test_a_part_that_needs_a_human_and_changes_during_the_repair(lab, settings):
    lab.cloud[GROUP]["ingress"], lab.cloud[BUCKET]["replication_configuration"] = OPEN, COPY
    detect(settings)
    worse = [{"role": "somebody", "rules": [{"id": "copy-everything", "destination": [{"bucket": "elsewhere"}]}]}]
    lab.during = lambda: lab.cloud[BUCKET].update(replication_configuration=worse)
    approve_and_repair(settings, "INC-0001")
    lab.during = lambda: None
    assert len(lab.sent) == 2 and "elsewhere" in lab.sent[-1][1][0]


def test_an_accepted_change_is_finished_when_the_code_has_it(lab, settings):
    lab.cloud[GROUP]["ingress"] = WIDER
    detect(settings)
    accept(settings, "INC-0001", "Saif", "second office")
    lab.code[GROUP] = {**lab.code[GROUP], "ingress": WIDER}
    assert detect(settings).status == CLEAN
    assert Incidents(settings).get("INC-0001")["status"] == "accepted: no difference is left"
    lab.code[GROUP] = {**lab.code[GROUP], "ingress": SAFE}  # much later, a reviewed change of the code
    assert deploy(settings) == [GROUP]


def test_the_soc_hears_about_an_incident_that_ended_while_n8n_was_down(lab, settings, monkeypatch):
    good = soar.send_alert
    monkeypatch.setattr(soar, "send_alert", lambda settings, incident: (_ for _ in ()).throw(DriftGuardError("n8n does not answer")))
    lab.cloud[GROUP]["ingress"] = OPEN
    detect(settings)
    detect(settings)
    assert actions(settings).count("alert-failed") == 1  # said once, not at every check
    lab.cloud[GROUP]["ingress"] = SAFE
    monkeypatch.setattr(soar, "send_alert", good)
    assert detect(settings).status == CLEAN
    assert [name for name, _ in lab.sent] == ["INC-0001"]


def test_a_program_that_stops_between_two_files_forgets_nothing(lab, settings, monkeypatch):
    lab.cloud[BUCKET]["replication_configuration"] = COPY
    detect(settings)
    approve_and_repair(settings, "INC-0001")
    lab.cloud[GROUP]["ingress"] = OPEN
    move = Incidents.move
    monkeypatch.setattr(Incidents, "move", lambda *args, **more: (_ for _ in ()).throw(KeyboardInterrupt))
    with pytest.raises(KeyboardInterrupt):
        detect(settings)
    monkeypatch.setattr(Incidents, "move", move)
    assert {f["rule"] for f in detect(settings).findings} == {"DG-S3-06", "DG-NET-01"}
    assert [incident["id"] for incident in Incidents(settings).open()] == ["INC-0002"]


def test_a_finished_deployment_knows_its_cloud(lab, settings):
    (settings.data / "emulator-id").unlink()  # the deployment stopped just before its last line
    assert deploy(settings) == []
    lab.cloud.clear()
    assert detect(settings).status == DRIFT   # and not "the emulator restarted"


def test_a_check_without_an_answer_is_recorded(lab, settings, monkeypatch):
    """Before, the dashboard still showed the last good check."""
    monkeypatch.setattr(detector, "find_drift", lambda terraform: 1 / 0)
    before = len(read_events(settings))
    with pytest.raises(ZeroDivisionError):
        detect(settings)
    last = read_events(settings)[-1]
    assert (last["driftguard.status"], last["event.outcome"], len(read_events(settings)) - before) == ("check failed", "failure", 1)


def test_a_refused_deployment_raises_the_alarm_itself(lab, settings):
    lab.cloud[GROUP]["ingress"] = OPEN
    with pytest.raises(DriftGuardError, match="INC-0001"):
        deploy(settings)
    assert len(lab.sent) == 1 and actions(settings)[-1] == "deploy-refused"


def test_a_refused_repair_is_recorded(lab, settings):
    lab.cloud[GROUP]["ingress"] = OPEN
    detect(settings)
    lab.code[GROUP] = {**lab.code[GROUP], "ingress": WIDER}
    with pytest.raises(DriftGuardError, match="changed since the last deployment"):
        approve_and_repair(settings, "INC-0001")
    assert actions(settings)[-1] == "repair-refused" and Incidents(settings).get("INC-0001")["status"] == "approved"

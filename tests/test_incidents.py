"""An incident is opened once, and nothing is repaired without a valid approval."""
from dataclasses import replace

import pytest
from conftest import finding

from driftguard import repair as repair_module
from driftguard.detector import CLEAN, LAB_DOWN, Check
from driftguard.events import read_events
from driftguard.incidents import Incidents
from driftguard.repair import refuse_surprises, repair
from driftguard.rules import Change
from driftguard.settings import DriftGuardError


@pytest.fixture
def no_terraform(monkeypatch):
    """Any use of Terraform in the test is a failure."""
    def explode(*args, **kwargs):
        raise AssertionError("Terraform must not run")
    monkeypatch.setattr(repair_module, "Terraform", explode)
    monkeypatch.setattr(repair_module, "check", explode)


def test_same_change_gives_one_incident(settings, drift):
    book = Incidents(settings)
    first, new = book.update(drift)
    again, new_again = book.update(drift)
    assert (first["id"], new, again["id"], new_again) == ("INC-0001", True, "INC-0001", False)
    assert first["severity"] == "critical"


def test_other_change_replaces_the_incident(settings, drift):
    book = Incidents(settings)
    book.update(drift)
    second, new = book.update(replace(drift, findings=[finding(after=[{"from_port": 3389}])]))
    assert new and second["id"] == "INC-0002"
    assert book.get("INC-0001")["status"].startswith("closed")


def test_clean_check_closes_and_lab_down_does_not(settings, drift):
    book = Incidents(settings)
    book.update(drift)
    book.update(Check(LAB_DOWN))
    assert len(book.open()) == 1
    book.update(Check(CLEAN))
    assert book.open() == []


@pytest.mark.parametrize("name", ["INC-0099", "../secret", "INC-../../x", "", "inc"])
def test_unknown_incident(settings, name):
    with pytest.raises(DriftGuardError):
        Incidents(settings).get(name)


def test_no_repair_without_approval(settings, drift, no_terraform):
    incident, _ = Incidents(settings).update(drift)
    with pytest.raises(DriftGuardError, match="REFUSED.*not approved"):
        repair(settings, incident["id"])
    assert read_events(settings)[-1]["event.action"] == "repair-refused"
    assert read_events(settings)[-1]["event.outcome"] == "failure"


def test_no_repair_when_the_file_was_edited_after_the_approval(settings, drift, no_terraform):
    book = Incidents(settings)
    incident, _ = book.update(drift)
    incident = book.approve(incident["id"], "Saif")
    incident["findings"][0]["after"] = "something else"
    book.save(incident)
    with pytest.raises(DriftGuardError, match="REFUSED"):
        repair(settings, incident["id"])


def test_no_repair_when_the_lab_changed_after_the_approval(settings, drift, monkeypatch):
    applied = []

    class FakeTerraform:
        def __init__(self, settings): pass
        def plan(self, *args): return True, "plan"
        def apply(self, file): applied.append(file)

    monkeypatch.setattr(repair_module, "Terraform", FakeTerraform)
    monkeypatch.setattr(repair_module, "check", lambda *args: replace(drift, findings=[finding(after="worse")]))
    book = Incidents(settings)
    incident, _ = book.update(drift)
    book.approve(incident["id"], "Saif")
    with pytest.raises(DriftGuardError, match="changed again after the approval"):
        repair(settings, incident["id"])
    assert applied == []


def test_a_crash_leaves_no_half_incident(settings, drift, monkeypatch):
    """write_text() empties the file first. A computer that stopped at this moment left an empty incident."""
    book = Incidents(settings)
    incident, _ = book.update(drift)
    monkeypatch.setattr("pathlib.Path.replace", lambda *args: (_ for _ in ()).throw(KeyboardInterrupt))
    with pytest.raises(KeyboardInterrupt):
        book.save({**incident, "status": "new"})
    assert book.get("INC-0001")["status"] == "waiting for approval" and len(book.all()) == 1


def test_a_damaged_incident_is_a_clear_error(settings, drift):
    book = Incidents(settings)
    book.update(drift)
    (book.folder / "INC-0001.json").write_text("")
    with pytest.raises(DriftGuardError, match="INC-0001.json is damaged"):
        book.unresolved()


def test_manual_work_can_be_approved_when_the_code_can_do_it(settings, drift):
    book = Incidents(settings)
    incident, _ = book.update(drift)
    book.move(incident, "needs manual work", "x", "y")
    book.update(replace(drift, findings=[finding(repairable=False)]))
    with pytest.raises(DriftGuardError, match="cannot be approved"):
        book.approve("INC-0001", "Saif")
    book.update(drift)  # the same change, but now Terraform has code for it
    assert book.approve("INC-0001", "Saif")["status"] == "approved"


def test_only_a_waiting_incident_can_be_approved(settings, drift):
    book = Incidents(settings)
    incident, _ = book.update(drift)
    book.approve(incident["id"], "Saif")
    with pytest.raises(DriftGuardError, match="cannot be approved"):
        book.approve(incident["id"], "Saif")


OLD = {("aws_security_group.admin", "ingress"): ["old"], ("aws_x.gone", "*"): {"size": 1, "id": "i-1"}}


@pytest.mark.parametrize("change, message", [
    (Change("aws_security_group.admin", "aws_security_group", "*", "deleted"), "would delete"),
    (Change("aws_vpc.lab", "aws_vpc", "cidr_block", "changed", 1, 2), "nobody approved"),
    (Change("aws_security_group.admin", "aws_security_group", "ingress", "changed", ["bad"], ["new code"]), "changed since"),
    (Change("aws_x.gone", "aws_x", "*", "created", None, {"size": 2}), "changed since"),
])
def test_the_repair_plan_may_only_bring_back_the_old_values(change, message):
    with pytest.raises(DriftGuardError, match=message):
        refuse_surprises([change], OLD)


def test_a_correct_repair_plan_is_accepted():
    refuse_surprises([Change("aws_security_group.admin", "aws_security_group", "ingress", "changed", ["bad"], ["old"]),
                      Change("aws_x.gone", "aws_x", "*", "created", None, {"size": 1, "id": None})], OLD)

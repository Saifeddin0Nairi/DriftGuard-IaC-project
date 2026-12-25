"""The gate must block for the right reasons, and must never pass by accident."""
import json
import subprocess
from pathlib import Path
import xml.etree.ElementTree as ET

import pytest

from driftguard import scan as gate
from driftguard.settings import ROOT, DriftGuardError, ScanError

POLICY = gate.load_policy(ROOT)


def result(check, file="main.tf"):
    return {"check_id": check, "check_name": "name", "resource": "aws_x.y", "file_path": f"\\{file}", "file_line_range": [3, 9]}


def report(**results):
    return [{"check_type": "terraform", "results": {"parsing_errors": [], **results}}]


def test_policy_has_10_to_15_blocking_checks_with_a_reason():
    assert 10 <= len(POLICY["blocking"]) <= 15
    assert all(len(reason) > 20 for reason in POLICY["blocking"].values())


def test_blocking_and_reported(tmp_path):
    found = gate.sort_findings(POLICY, report(failed_checks=[result("CKV_AWS_24"), result("CKV_AWS_144")]), [], tmp_path)
    assert [item["check"] for item in found["blocking"]] == ["CKV_AWS_24"]
    assert [item["check"] for item in found["reported"]] == ["CKV_AWS_144"]
    assert found["blocking"][0]["file"] == "main.tf"


def test_a_comment_cannot_skip_a_blocking_check(tmp_path):
    found = gate.sort_findings(POLICY, report(skipped_checks=[result("CKV_AWS_24"), result("CKV_AWS_144")]), [], tmp_path)
    assert len(found["blocking"]) == 1 and "comment" in found["blocking"][0]["reason"]


def test_a_secret_blocks(tmp_path):
    leak = {"File": str(tmp_path / "a.tf"), "RuleID": "aws-access-token", "Description": "AWS", "StartLine": 4}
    found = gate.sort_findings(POLICY, report(), [leak], tmp_path)
    assert found["secrets"][0]["file"] == "a.tf"


def fake_run(code=0, output=""):
    return lambda *args, **kwargs: subprocess.CompletedProcess(args, code, output, "the scanner crashed")


@pytest.mark.parametrize("code, output", [
    (2, ""), (2, json.dumps(report(passed_checks=[]))), (0, ""), (0, "not json"), (0, json.dumps({"passed": 0, "failed": 0})),
    (0, json.dumps([{"results": {"parsing_errors": ["/broken.tf"]}}]))])
def test_checkov_problems_are_errors_not_passes(tmp_path, monkeypatch, code, output):
    monkeypatch.setattr(gate, "checkov_command", lambda root: ["checkov"])
    monkeypatch.setattr(gate.subprocess, "run", fake_run(code, output))
    with pytest.raises(ScanError) as error:
        gate.run_checkov(ROOT, tmp_path)
    assert error.value.exit_code == 2  # 1 means "blocked": a pipeline must see the difference


def test_gitleaks_crash_is_an_error(tmp_path, monkeypatch):
    monkeypatch.setattr(gate.shutil, "which", lambda *args, **kwargs: "gitleaks")
    monkeypatch.setattr(gate.subprocess, "run", fake_run(1))
    with pytest.raises(DriftGuardError):
        gate.run_gitleaks(ROOT, tmp_path, tmp_path / "report.json")


def test_a_config_file_in_the_folder_cannot_switch_checks_off(tmp_path):
    (tmp_path / ".checkov.yaml").write_text("skip-check: [CKV_AWS_24]")
    with pytest.raises(ScanError, match="switch checks off"):
        gate.refuse_switches(tmp_path)
    (tmp_path / ".checkov.yaml").rename(tmp_path / ".gitleaksignore")
    with pytest.raises(ScanError, match="switch checks off"):
        gate.refuse_switches(tmp_path)


def test_terraform_json_files_are_refused(tmp_path):
    """Terraform reads them, Checkov does not: they were a way around the gate."""
    (tmp_path / "extra.tf.json").write_text("{}")
    with pytest.raises(ScanError, match="Checkov does not"):
        gate.refuse_switches(tmp_path)


def test_no_configuration_from_outside_can_change_the_scan(tmp_path, monkeypatch):
    """Checkov also reads .checkov.yaml in the current folder and in the home folder, and CKV_ variables."""
    seen = {}

    def spy(command, **more):
        seen.update(more, home=list(Path(more["env"]["HOME"]).iterdir()))
        return subprocess.CompletedProcess(command, 0, json.dumps(report()), "")

    monkeypatch.setattr(gate, "checkov_command", lambda root: ["checkov"])
    monkeypatch.setenv("CKV_SKIP_CHECK", "CKV_AWS_24")
    monkeypatch.setattr(gate.subprocess, "run", spy)
    gate.ask_checkov(ROOT, tmp_path, "-d", str(tmp_path))
    assert seen["home"] == [] and seen["env"]["USERPROFILE"] == seen["env"]["HOME"]
    assert seen["cwd"] == tmp_path  # same drive as the code: on Windows, Checkov cannot work across two drives
    assert not any(name.startswith("CKV_") for name in seen["env"])


def test_the_final_plan_is_scanned_too(settings, monkeypatch):
    halves = {"address": "module.x.aws_security_group.h", "type": "aws_security_group", "values": {"ingress": [
        {"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/1", "128.0.0.0/1"]}]}}
    plan = {"planned_values": {"root_module": {"resources": [], "child_modules": [{"resources": [halves]}]}}}
    monkeypatch.setattr(gate, "ask_checkov", lambda *args: report(failed_checks=[result("CKV_AWS_24"), result("CKV_AWS_144")]))
    assert [item["check"] for item in gate.scan_plan(settings, plan)] == ["CKV_AWS_24", "DG-NET-01"]
    outside = {"address": "aws_vpc_security_group_ingress_rule.x", "type": "aws_vpc_security_group_ingress_rule",
               "values": {"ip_protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_ipv4": "0.0.0.0/1"}}
    plan = {"planned_values": {"root_module": {"resources": [outside]}}}
    assert [item["check"] for item in gate.scan_plan(settings, plan)] == ["CKV_AWS_24", "DG-NET-01"]
    monkeypatch.setattr(gate, "ask_checkov", lambda *args: [{"passed": 0}])
    with pytest.raises(ScanError):
        gate.scan_plan(settings, plan)


def test_junit(tmp_path):
    found = gate.sort_findings(POLICY, report(failed_checks=[result("CKV_AWS_24"), result("CKV_AWS_144")],
                                              passed_checks=[result("CKV_AWS_25")]), [], tmp_path)
    gate.write_junit({"target": "x", "seconds": 1.0, **found}, tmp_path / "junit.xml")
    suite = ET.parse(tmp_path / "junit.xml").getroot()[0]
    assert (suite.get("tests"), suite.get("failures"), suite.get("skipped")) == ("3", "1", "1")

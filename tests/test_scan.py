"""The gate must block for the right reasons, and must never pass by accident."""
import json
import subprocess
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
    (2, ""), (0, ""), (0, "not json"), (0, json.dumps({"passed": 0, "failed": 0})),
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
    with pytest.raises(DriftGuardError, match="switch checks off"):
        gate.run_checkov(ROOT, tmp_path)


def test_junit(tmp_path):
    found = gate.sort_findings(POLICY, report(failed_checks=[result("CKV_AWS_24"), result("CKV_AWS_144")],
                                              passed_checks=[result("CKV_AWS_25")]), [], tmp_path)
    gate.write_junit({"target": "x", "seconds": 1.0, **found}, tmp_path / "junit.xml")
    suite = ET.parse(tmp_path / "junit.xml").getroot()[0]
    assert (suite.get("tests"), suite.get("failures"), suite.get("skipped")) == ("3", "1", "1")

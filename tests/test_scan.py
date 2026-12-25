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


def test_every_blocking_check_has_a_reason():
    checkov = [name for name in POLICY["blocking"] if name.startswith("CKV")]
    assert len(checkov) == 16 and {"DG-NET-01", "DG-IAM-01", "DG-S3-02", "DG-ANS-01"} <= set(POLICY["blocking"])
    assert all(len(reason) > 20 for reason in POLICY["blocking"].values())


@pytest.mark.parametrize("old, new", [("blocking:", "blocking: []\nother:"), ("CKV_AWS_24", "CKV_AWS_024"), ("CKV_AWS_24", "SSH"),
                                      ("ansible:", "ansible: []\nother:")])
def test_a_mistake_in_the_policy_is_an_error(tmp_path, old, new):
    """Before, an empty list or a wrong number switched checks off without a word."""
    (tmp_path / "rules").mkdir()
    (tmp_path / "rules" / "severity.yml").write_text((ROOT / "rules" / "severity.yml").read_text("utf-8"), "utf-8")
    (tmp_path / "rules" / "gate.yml").write_text((ROOT / "rules" / "gate.yml").read_text("utf-8").replace(old, new, 1), "utf-8")
    with pytest.raises(ScanError, match="gate.yml"):
        gate.load_policy(tmp_path)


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
    (0, json.dumps([{"results": {"parsing_errors": ["/broken.tf"]}}])), (0, json.dumps(report(passed_checks=[])))])
def test_checkov_problems_are_errors_not_passes(tmp_path, monkeypatch, code, output):
    monkeypatch.setattr(gate, "checkov_command", lambda root: ["checkov"])
    monkeypatch.setattr(gate.subprocess, "run", fake_run(code, output))
    with pytest.raises(ScanError) as error:
        gate.run_checkov(ROOT, tmp_path)
    assert error.value.exit_code == 2  # 1 means "blocked": a pipeline must see the difference


@pytest.mark.parametrize("code, report", [(1, None), (0, None), (3, "[]"), (0, '[{"File": "00001.txt"}]')])
def test_gitleaks_problems_are_errors(tmp_path, monkeypatch, code, report):
    """The last two: the exit code and the report must say the same."""
    def run(command, **more):
        if report:
            Path(command[-1]).write_text(report)
        return subprocess.CompletedProcess(command, code, "", "crashed")
    monkeypatch.setattr(gate, "find_program", lambda *args: "gitleaks")
    monkeypatch.setattr(gate.subprocess, "run", run)
    with pytest.raises(DriftGuardError, match="did not finish"):
        gate.run_gitleaks(ROOT, tmp_path)


def test_file_names_do_not_count_for_gitleaks(tmp_path, monkeypatch):
    """Gitleaks skips main.branch.tf (.br looks like an archive) and node_modules. Terraform does not."""
    code, copy = tmp_path / "code", tmp_path / "copy"
    for name in ("main.branch.tf", "node_modules/x/main.tf", ".git/config", ".terraform/providers/aws.exe"):
        (code / name).parent.mkdir(parents=True, exist_ok=True)
        (code / name).write_text("text")
    (code / "powershell.tf").write_bytes("text".encode("utf-16"))
    (code / "picture.png").write_bytes(b"\x89PNG\0\0")
    copy.mkdir()
    names = gate.neutral_copy(code, copy)
    assert {file.relative_to(code).as_posix() for file in names.values()} == {"main.branch.tf", "node_modules/x/main.tf", "powershell.tf"}
    assert {file.read_text("utf-8") for file in copy.iterdir()} == {"text"}
    monkeypatch.setattr(gate, "LARGEST", 3)
    with pytest.raises(ScanError, match="too large"):
        gate.neutral_copy(code, copy)


def test_a_config_file_in_the_folder_cannot_switch_checks_off(tmp_path):
    (tmp_path / ".checkov.yaml").write_text("skip-check: [CKV_AWS_24]")
    with pytest.raises(ScanError, match="switch checks off"):
        gate.refuse_unreadable(tmp_path)
    (tmp_path / ".checkov.yaml").rename(tmp_path / ".gitleaksignore")
    with pytest.raises(ScanError, match="switch checks off"):
        gate.refuse_unreadable(tmp_path)


def test_terraform_json_files_are_refused(tmp_path):
    """Terraform reads them, Checkov does not: they were a way around the gate."""
    (tmp_path / "extra.tf.json").write_text("{}")
    with pytest.raises(ScanError, match="Checkov does not"):
        gate.refuse_unreadable(tmp_path)


@pytest.mark.parametrize("source", ['"terraform-aws-modules/vpc/aws"', '"git::https://example.com/net.git"', "local.where", '"${path.module}/x"'])
def test_a_module_that_nobody_can_read_is_refused(tmp_path, source):
    (tmp_path / "main.tf").write_text(f'module "net" {{\n  source = {source}\n}}\n')
    with pytest.raises(ScanError, match='cannot read the module "net"'):
        gate.refuse_unreadable(tmp_path)


def test_the_scan_really_uses_these_guards(settings, tmp_path, monkeypatch):
    """One line less in scan() must not go unnoticed: each guard is tried through scan() itself."""
    monkeypatch.setattr(gate, "run_checkov", lambda *args: report(passed_checks=[result("CKV_AWS_25")]))
    monkeypatch.setattr(gate, "run_gitleaks", lambda *args: [])
    code = tmp_path / "code"
    code.mkdir()
    (code / "main.tf").write_text('resource "aws_vpc" "x" {}\n')
    assert gate.scan(settings, code)["result"] == "passed"
    for name, text, error in ((".checkov.yaml", "x", "switch checks off"), ("a.tf.json", "{}", "Checkov does not"), ("b.tf", "x {", "cannot read b.tf"),
                              ("site.yml", "- a: [", "cannot read site.yml"), ("m.tf", 'module "x" {\n  source = "a/b/c"\n}', "cannot read the module")):
        (code / name).write_text(text)
        with pytest.raises(ScanError, match=error):
            gate.scan(settings, code)
        (code / name).unlink()
    (code / "site.yml").write_text("- tasks:\n    - name: get it\n      get_url:\n        url: http://example.com/x\n")
    assert [item["check"] for item in gate.scan(settings, code)["blocking"]] == ["DG-ANS-01"]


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
    assert seen["env"]["PYTHONSAFEPATH"] == "1"  # and Python may not load anything from there
    assert {name for name in seen["env"] if name.startswith("CKV_")} == {"CKV_IGNORE_HIDDEN_DIRECTORIES", "CKV_IGNORED_DIRECTORIES"}  # ours


def test_checkov_never_loads_code_from_the_scanned_folder():
    """A folder "checkov" in the scanned code replaced the real scanner, and the gate said "passed"."""
    assert gate.checkov_command(ROOT)[1:] == ["-P", "-m", "checkov.main"]


def test_one_danger_gives_one_line(tmp_path):
    own = {"check": "DG-ANS-01", "name": "x", "resource": "get_url: Agent", "file": "main.tf", "line": 1}
    twice = report(failed_checks=[result("CKV_AWS_24"), result("DG-NET-01"), {**result("CKV2_ANSIBLE_2"), "resource": "tasks.get_url.Agent"}])
    found = gate.sort_findings(POLICY, twice, [], tmp_path, [own, {**own, "resource": "get_url: Other"}])
    assert [(item["check"], item["resource"]) for item in found["blocking"]] == [
        ("CKV_AWS_24", "aws_x.y"), ("CKV2_ANSIBLE_2", "get_url: Agent"), ("DG-ANS-01", "get_url: Other")]


def plan_with(kind, unknown, code=(), name="x", module=""):
    """The parts of a Terraform plan that late_values() reads."""
    inside = {"resources": [{"address": f"{kind}.{name}", "expressions": dict.fromkeys(code, {})}]}
    root = {"module_calls": {module: {"module": inside}}} if module else inside
    return {"configuration": {"root_module": root}, "resource_changes": [{
        "address": (f"module.{module}[0]." if module else "") + f'{kind}.{name}["a.b"]', "type": kind,
        "change": {"actions": ["create"], "after_unknown": unknown}}]}


@pytest.mark.parametrize("kind, unknown, code, late", [
    ("aws_iam_role_policy", {"policy": True, "id": True}, ["policy"], ["policy"]),
    ("aws_s3_bucket", {"policy": True}, ["bucket"], []),                                   # not in the code: AWS decides it
    ("aws_security_group", {"ingress": [{"cidr_blocks": [True]}]}, ["ingress"], ["ingress"]),
    ("aws_security_group", {"ingress": True}, ["ingress"], ["ingress"]),
    ("aws_security_group", {"ingress": [{"cidr_blocks": [False], "security_groups": True}]}, ["ingress"], []),
    ("aws_vpc_security_group_ingress_rule", {"cidr_ipv4": True}, ["cidr_ipv4"], ["cidr_ipv4"]),
    ("aws_vpc_security_group_ingress_rule", {"security_group_id": True}, ["security_group_id"], []),
    ("aws_s3_bucket_public_access_block", {"block_public_acls": True, "bucket": True}, ["block_public_acls", "bucket"], ["block_public_acls"]),
    ("aws_vpc", {"id": True}, ["cidr_block"], []),
])
@pytest.mark.parametrize("module", ["", "net"])
def test_values_that_terraform_does_not_know_yet(settings, kind, unknown, code, late, module):
    rules = gate.Rules(ROOT / "rules" / "severity.yml")
    found = gate.late_values(plan_with(kind, unknown, code, module=module), rules)
    assert list(found.values()) == ([late] if late else [])


def test_a_late_value_without_its_code_counts(settings):
    plan = plan_with("aws_iam_role_policy", {"policy": True}, ["policy"])
    plan["configuration"] = {}
    assert gate.late_values(plan, gate.Rules(ROOT / "rules" / "severity.yml"))


def test_the_final_plan_is_scanned_too(settings, monkeypatch):
    halves = {"address": "module.x.aws_security_group.h", "type": "aws_security_group", "values": {"ingress": [
        {"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/1", "128.0.0.0/1"]}]}}
    plan = {"planned_values": {"root_module": {"resources": [], "child_modules": [{"resources": [halves]}]}}}
    monkeypatch.setattr(gate, "ask_checkov", lambda *args: report(failed_checks=[result("CKV_AWS_24"), result("CKV_AWS_144")]))
    assert [item["check"] for item in gate.scan_plan(settings, plan)] == ["CKV_AWS_24", "DG-NET-01"]
    same = {**result("CKV_AWS_24"), "resource": halves["address"]}  # Checkov found the same resource: one line is enough
    monkeypatch.setattr(gate, "ask_checkov", lambda *args: report(failed_checks=[same]))
    assert [item["check"] for item in gate.scan_plan(settings, plan)] == ["CKV_AWS_24"]
    monkeypatch.setattr(gate, "ask_checkov", lambda *args: report(failed_checks=[result("CKV_AWS_24"), result("CKV_AWS_144")]))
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

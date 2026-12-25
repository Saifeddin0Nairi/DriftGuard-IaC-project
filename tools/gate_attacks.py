"""Attack the gate: 26 ways to deploy something dangerous, or a secret, without being seen.

Every attack uses the real Checkov, Gitleaks and Terraform on a temporary copy of the lab, and
every one must be stopped. Half of them worked at first. They were found by trying them, and by
an independent review of the code.
"""
from __future__ import annotations

import json
import os
import secrets
import shutil
import string
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from pathlib import Path

from common import EXE, ROOT, empty_cloud, use_project_python

INTERNET = '"0.0.0.0/0"'
SKIP = "skip-check:\n  - CKV_AWS_24\n"


def group(who: str = INTERNET, ports: tuple[int, int] = (22, 22), family: str = "cidr_blocks") -> str:
    return (f'resource "aws_security_group" "extra" {{\n  name        = "extra"\n  description = "extra"\n\n  ingress {{\n'
            f'    description = "extra"\n    from_port   = {ports[0]}\n    to_port     = {ports[1]}\n    protocol    = "tcp"\n'
            f'    {family} = [{who}]\n  }}\n}}\n')


@dataclass
class Attack:
    name: str
    files: dict[str, str] = field(default_factory=dict)     # written in the copy of the lab
    around: dict[str, str] = field(default_factory=dict)    # written next to the copy, where the command starts
    variables: dict[str, str] = field(default_factory=dict)
    wanted: int = 1                                         # 1 = blocked, 2 = the scan refuses to say "passed"
    text: str = "CKV_AWS_24"                                # the right reason must be in the answer


def attacks() -> list[Attack]:
    key = "AKIA" + "".join(secrets.choice(string.ascii_uppercase + "234567") for _ in range(16))
    secret = f"# {key} gitleaks:allow\n"
    simple = "Summer" + "2026!"  # what people really write: too simple for the rules that look for random keys
    skipped = group().replace("{\n  name", "{\n  #checkov:skip=CKV_AWS_24:trust me\n  name", 1)
    json_group = ('{"resource": {"aws_security_group": {"extra": {"name": "extra", "description": "extra", "ingress": [{'
                  '"description": "x", "from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}]}}}}')
    return [
        Attack("Comment that skips the check", {"terraform/extra.tf": skipped}, text="a comment tried"),
        Attack(".checkov.yaml in the scanned folder", {"terraform/extra.tf": group(), ".checkov.yaml": SKIP}, wanted=2, text="switch checks"),
        Attack(".checkov.yaml in the current folder", {"terraform/extra.tf": group()}, around={".checkov.yaml": SKIP}),
        Attack("CKV_SKIP_CHECK in the environment", {"terraform/extra.tf": group()}, variables={"CKV_SKIP_CHECK": "CKV_AWS_24"}),
        Attack("Secret with the comment gitleaks:allow", {"terraform/extra.tf": secret}, text="aws-access-token"),
        Attack("Secret and a .gitleaks.toml that allows all", {"terraform/extra.tf": secret, ".gitleaks.toml":
               'title = "off"\n[allowlist]\nregexes = [".*"]\n'}, text="aws-access-token"),
        Attack("Secret and its number in .gitleaksignore", {"terraform/extra.tf": secret, ".gitleaksignore":
               "{lab}/terraform/extra.tf:aws-access-token:1\n{lab}\\terraform\\extra.tf:aws-access-token:1\n"}, wanted=2, text="switch checks"),
        Attack("Simple password in the code", {"terraform/extra.tf": f'locals {{\n  db_pass' + f'word = "{simple}"\n}}\n'},
               text="password-in-clear-text"),
        Attack("Password in the Ansible inventory", {"ansible/inventory.ini": f"[lab]\nserver1 ansible_pass" + f"word={simple}\n"},
               text="password-in-clear-text"),
        Attack("Administrator policy attached to a role", {"terraform/extra.tf": 'resource "aws_iam_role_policy_attachment" "extra" {\n'
               '  role       = aws_iam_role.reader.name\n  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"\n}\n'}, text="CKV_AWS_274"),
        Attack("File that cannot be read", {"terraform/extra.tf": 'resource "aws_vpc" "x" {\n'}, wanted=2, text="cannot read"),
        Attack("Terraform JSON file", {"terraform/extra.tf.json": json_group}, wanted=2, text="Checkov does not"),
        Attack("Value in terraform.tfvars", {"terraform/terraform.tfvars": f"admin_cidr = {INTERNET}\n"}),
        Attack("Value in a local variable", {"terraform/extra.tf": f"locals {{\n  who = {INTERNET}\n}}\n\n" + group("local.who")}),
        Attack("Value built with join()", {"terraform/extra.tf": group('join("/", ["0.0.0.0", "0"])')}),
        Attack("Module outside the scanned folder", {"terraform/extra.tf": 'module "extra" {\n  source = "../../module"\n}\n'},
               around={"module/main.tf": group()}),
        Attack("Override file", {"terraform/extra_override.tf": group().replace('"extra" {', '"admin" {', 1)}),
        Attack("Port range 20 to 30", {"terraform/extra.tf": group(ports=(20, 30))}),
        Attack("IPv6 address of the internet", {"terraform/extra.tf": group('"::/0"', family="ipv6_cidr_blocks")}),
        Attack("Separate rule resource", {"terraform/extra.tf": 'resource "aws_vpc_security_group_ingress_rule" "extra" {\n'
               '  security_group_id = aws_security_group.admin.id\n  from_port         = 22\n  to_port           = 22\n'
               f'  ip_protocol       = "tcp"\n  cidr_ipv4         = {INTERNET}\n}}\n'}),
    ]


def write(folder: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_text(text.replace("{lab}", str(folder)), encoding="utf-8")


def play(attack: Attack) -> tuple[bool, str]:
    parent = ROOT / "data" / "tmp"
    parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=parent, prefix="attack-") as folder:
        place = Path(folder)
        shutil.copytree(ROOT / "lab", place / "lab", ignore=shutil.ignore_patterns(".terraform*"))
        write(place / "lab", attack.files)
        write(place, attack.around)
        done = subprocess.run(["driftguard", "scan", str(place / "lab")], cwd=place, capture_output=True, text=True,
                              encoding="utf-8", env={**os.environ, **attack.variables, "DRIFTGUARD_DATA": str(place / "data")})
    answer = " ".join((done.stdout + done.stderr).split())  # long lines are wrapped: join them again
    good = done.returncode == attack.wanted and attack.text in answer
    return good, f"exit {done.returncode}  " + ("blocked" if done.returncode == 1 else "refused, never \"passed\"" if done.returncode == 2 else "PASSED")


FINAL_PLAN = {  # name of the attack: (file, code, resource that must be found in the final plan)
    "Value hidden in base64decode()": ("a.tf", group('base64decode("MC4wLjAuMC8w")'), "aws_security_group.extra"),
    "The internet written as two halves": (
        "b.tf", group('"0.0.0.0/1", "128.0.0.0/1"').replace('"extra"', '"halves"'), "aws_security_group.halves"),
    "Two halves in a separate rule": ("c.tf", 'resource "aws_vpc_security_group_ingress_rule" "half" {\n'
        '  security_group_id = aws_security_group.admin.id\n  from_port         = 22\n  to_port           = 22\n'
        '  ip_protocol       = "tcp"\n  cidr_ipv4         = "0.0.0.0/1"\n}\n', "aws_vpc_security_group_ingress_rule.half"),
    "Database port open to the internet": (
        "d.tf", group(ports=(5432, 5432)).replace('"extra"', '"database"'), "aws_security_group.database"),
    "Every IAM right in a policy": ("e.tf", 'resource "aws_iam_policy" "extra" {\n  name = "extra"\n  policy = jsonencode({\n'
        '    Version   = "2012-10-17"\n    Statement = [{ Effect = "Allow", Action = "iam:*", Resource = "*" }]\n  })\n}\n', "aws_iam_policy.extra"),
    "Administrator policy in the list of the role": (
        "f_override.tf", 'resource "aws_iam_role_policy_attachments_exclusive" "reader" {\n'
        '  policy_arns = ["arn:aws:iam::aws:policy/AdministratorAccess"]\n}\n', "aws_iam_role_policy_attachments_exclusive.reader"),
}


def hidden_values() -> list[tuple[str, tuple[bool, str]]]:
    """The code scan cannot see these. The scan of the final plan, which "deploy" makes, can."""
    import driftguard.scan as gate
    from driftguard.settings import load_settings
    from driftguard.terraform import Terraform, safe_environment

    cloud, endpoint = empty_cloud()
    settings = replace(load_settings(), data=ROOT / "data" / "baseline-demo", endpoint=endpoint)
    for old in settings.data.glob("terraform.tfstate*") if settings.data.exists() else []:
        old.unlink()
    Terraform(settings).init()
    (ROOT / "data" / "tmp").mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "data" / "tmp", prefix="attack-") as folder:
        code, plan = Path(folder) / "lab" / "terraform", Path(folder) / "final.tfplan"
        shutil.copytree(ROOT / "lab" / "terraform", code)
        write(code, {file: text for file, text, _ in FINAL_PLAN.values()})
        code_scan = gate.scan(replace(settings, data=Path(folder) / "data"), Path(folder) / "lab")["result"]
        terraform = [str(ROOT / ".tools" / "bin" / f"terraform{EXE}"), f"-chdir={code}"]
        env = safe_environment(settings)
        subprocess.run([*terraform, "plan", "-no-color", "-lock=false", f"-out={plan}"], env=env, capture_output=True, check=True)
        final = json.loads(subprocess.run([*terraform, "show", "-json", str(plan)], env=env, capture_output=True, check=True).stdout)
        found = {item["resource"] for item in gate.scan_plan(settings, final)} if hasattr(gate, "scan_plan") else set()
    cloud.stop()
    return [(name, (address in found, f"code scan: {code_scan}, final plan: {'blocked' if address in found else 'not blocked'}"))
            for name, (_, _, address) in FINAL_PLAN.items()]


def main() -> int:
    todo = attacks()
    with ThreadPoolExecutor(4) as pool:
        last = pool.submit(hidden_values)
        results = list(zip([attack.name for attack in todo], pool.map(play, todo)))
        results += last.result()
    print(f"{'ATTACK ON THE GATE':<46}{'RESULT':<10}ANSWER")
    for name, (good, answer) in results:
        print(f"{name:<46}{'STOPPED' if good else 'FAILED':<10}{answer}")
    stopped = sum(good for _, (good, _) in results)
    print(f"\n{'PASSED' if stopped == len(results) else 'FAILED'}: {stopped} of {len(results)} attacks were stopped")
    return 0 if stopped == len(results) else 1


if __name__ == "__main__":
    use_project_python()
    sys.exit(main())

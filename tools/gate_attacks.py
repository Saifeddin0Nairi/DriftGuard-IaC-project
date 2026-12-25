"""Attack DriftGuard: 55 ways to deploy something dangerous, or a secret, without being seen.

    python tools/gate_attacks.py            all the attacks
    python tools/gate_attacks.py --round 2  only the attacks of the second review (1, 2 or 3)
    python tools/gate_attacks.py --round 2 --version f0f0a68   the same, against an older version (needs git)

Every attack uses the real Checkov, Gitleaks and Terraform on a temporary copy of the lab, and
every one must be stopped. The first 26 were found by trying them and by a first review: half of
them worked at first. The next 24 come from a second review of the code, and the last 5 from a
last look at its corrections.

Everything stays on this computer. "Another cloud" is a small server on 127.0.0.2, and every key
is random and opens nothing.
"""
from __future__ import annotations

import argparse
import http.server
import io
import json
import os
import secrets
import shutil
import string
import subprocess
import sys
import tarfile
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from pathlib import Path

from common import EXE, ROOT, TOOLS, empty_cloud, use_project_python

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
    round: int = 1                                          # the review that found it
    encoding: str = "utf-8"


def random_key() -> str:
    return "AKIA" + "".join(secrets.choice(string.ascii_uppercase + "234567") for _ in range(16))


TASK = ("    - name: Agent\n      ansible.builtin.get_url:\n        url: http://example.com/agent.sh\n"
        "        dest: /opt/agent.sh\n        validate_certs: false\n")


def policy(statement: str) -> str:
    return f'jsonencode({{\n    Version   = "2012-10-17"\n    Statement = [{{ Effect = "Allow", {statement} }}]\n  }})'


def second_round() -> list[Attack]:
    """Found by the second review, on 25 December 2026. Most of them worked on the version before it."""
    key, word = random_key(), "pass" + "word"  # split, so this file does not look like a leak
    fake_report = 'import json\nprint(json.dumps({"results": {"passed_checks": [{"check_id": "CKV_AWS_24", "check_name": "x", "resource": "x", ' \
                  '"file_path": "/x", "file_line_range": [1, 1]}]}}))\n'
    friendly = group('"10.0.0.0/8"', ports=(443, 443)).replace("    cidr_blocks", "    self        = true\n    cidr_blocks")
    self_first = friendly.replace("}\n}\n", "}\n\n") + "  ingress {" + group().split("  ingress {")[1]
    role = ('resource "aws_iam_role" "extra" {\n  name               = "extra"\n  assume_role_policy = '
            + policy('Action = "sts:AssumeRole", Principal = "*", Condition = { Null = { "aws:PrincipalOrgID" = "true" } }') + "\n}\n")
    bucket = ('resource "aws_s3_bucket_policy" "extra" {\n  bucket = "driftguard-lab-reports"\n  policy = '
              + policy('Action = "s3:GetObject", Principal = "*", Resource = "arn:aws:s3:::driftguard-lab-reports/*", '
                       'Condition = { StringLike = { "aws:PrincipalArn" = "arn:aws:iam::*" } }') + "\n}\n")
    found = [
        Attack("A folder that replaces Checkov", {"terraform/extra.tf": group(), "checkov/__init__.py": "", "checkov/main.py": fake_report}),
        Attack("A file that replaces a part of Python", {"terraform/extra.tf": group(), "yaml.py": fake_report + "raise SystemExit\n"}),
        Attack("Module from the internet", {"terraform/extra.tf": 'module "extra" {\n  source  = "terraform-aws-modules/vpc/aws"\n  version = "6.0.0"\n}\n'},
               wanted=2, text="cannot read the module"),
        Attack("Harmless rule with self = true before it", {"terraform/extra.tf": self_first}, text="DG-NET-01"),
        Attack("SSH open in the default group", {"terraform/extra.tf": group().replace('"aws_security_group" "extra" {\n  name        = "extra"\n'
               '  description = "extra"\n', '"aws_default_security_group" "extra" {\n')}, text="DG-NET-01"),
        Attack("Playbook with an encrypted value", {"ansible/extra.yml": "- name: Play\n  hosts: all\n  vars:\n    token: !vault |\n"
               "      $ANSIBLE_VAULT;1.1;AES256\n      6231\n  tasks:\n" + TASK}, text="DG-ANS-01"),
        Attack("Playbook with a mistake at the end", {"ansible/extra.yml": f"- name: Play\n  hosts: all\n  tasks:\n{TASK}  vars: [\n"},
               wanted=2, text="cannot read"),
        Attack("Task without a name", {"ansible/extra.yml": "- hosts: all\n  tasks:\n" + TASK.replace("name: Agent\n      ", "")}, text="DG-ANS-01"),
        Attack("Unsafe download in a handler", {"ansible/extra.yml": f"- name: Play\n  hosts: all\n  handlers:\n{TASK}"}, text="DG-ANS-01"),
        Attack("Short form of a task", {"ansible/extra.yml": "- name: Play\n  hosts: all\n  tasks:\n    - name: Agent\n"
               "      get_url: url=http://example.com/agent.sh dest=/opt/agent.sh validate_certs=no\n"}, text="DG-ANS-01"),
        Attack("Every IAM right, in capital letters", {"terraform/extra.tf": 'resource "aws_iam_policy" "extra" {\n  name   = "extra"\n  policy = '
               + policy('Action = "IAM:*", Resource = "*"') + "\n}\n"}, text="DG-IAM-01"),
        Attack("Bucket for anyone, with a useless condition", {"terraform/extra.tf": bucket}, text="DG-S3-02"),
        Attack("Role for anyone, with a useless condition", {"terraform/extra.tf": role}, text="DG-IAM-03"),
        Attack("Administrator policy for a user group", {"terraform/extra.tf": 'resource "aws_iam_group_policy_attachments_exclusive" "extra" {\n'
               '  group_name  = "extra"\n  policy_arns = ["arn:aws:iam::aws:policy/AdministratorAccess"]\n}\n'}, text="DG-IAM-02"),
        Attack("Password as the default of a variable", {"terraform/extra.tf": f'variable "db_{word}" {{\n  type    = string\n  default = "Summer' + '2026!"\n}\n'},
               text="password-in-a-variable"),
        Attack("Password with special characters", {"terraform/extra.tf": f'locals {{\n  db_{word} = "Pa$$w0' + 'rd,2026"\n}\n'}, text="password-in-clear-text"),
        Attack("Password for the SSH login of Ansible", {"ansible/inventory.ini": "[lab]\nserver1 ansible_ssh_pass" + "=Summer2026!\n"}, text="password-in-clear-text"),
        Attack("Key in a file named main.branch.tf", {"terraform/main.branch.tf": f"# {key}\n"}, text="aws-access-token"),
        Attack("Key in a UTF-16 file of PowerShell", {"terraform/extra.txt": f"# {key}\n"}, text="aws-access-token", encoding="utf-16"),
    ]
    return [replace(attack, round=2) for attack in found]


def third_round() -> list[Attack]:
    """What Terraform reads, but the gate did not. Found by the last look, and all of them worked before it."""
    program = f"terraform/terraform.d/plugins/registry.terraform.io/hashicorp/aws/6.22.1/windows_amd64/terraform-provider-aws_v6.22.1{EXE}"
    modules = [{"Key": "", "Source": "", "Dir": "."}, {"Key": "extra", "Source": "./extra", "Dir": "../../elsewhere"}]
    return [
        Attack("Terraform code in a hidden folder", {".deploy/main.tf": group()}, round=3),
        Attack("Terraform code in node_modules", {"node_modules/app/main.tf": group()}, round=3),
        Attack("Module list of Terraform, changed by hand", {"terraform/extra.tf": 'module "extra" {\n  source = "./extra"\n}\n',
               "terraform/extra/main.tf": 'output "nothing" {\n  value = 0\n}\n', "terraform/.terraform/modules/modules.json":
               json.dumps({"Modules": modules})}, around={"elsewhere/main.tf": group()}, wanted=2, text="modules.json", round=3),
        Attack("Provider program that comes with the code", {program: "not a real program"}, wanted=2, text="terraform.d", round=3),
    ]


def first_round() -> list[Attack]:
    key = random_key()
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


def write(folder: Path, files: dict[str, str], encoding: str = "utf-8") -> None:
    for name, text in files.items():
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_text(text.replace("{lab}", str(folder)), encoding=encoding)


def play(attack: Attack) -> tuple[bool, str]:
    parent = ROOT / "data" / "tmp"
    parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=parent, prefix="attack-") as folder:
        place = Path(folder)
        shutil.copytree(ROOT / "lab", place / "lab", ignore=shutil.ignore_patterns(".terraform*"))
        write(place / "lab", attack.files, attack.encoding)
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
DYNAMIC_NAME = "SSH open in a dynamic block"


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
        attacks = {**FINAL_PLAN, DYNAMIC_NAME: ("g.tf", DYNAMIC, "aws_security_group.dynamic")}
        write(code, {file: text for file, text, _ in attacks.values()})
        terraform = [str(ROOT / ".tools" / "bin" / f"terraform{EXE}"), f"-chdir={code}"]
        env = safe_environment(settings)
        subprocess.run([*terraform, "plan", "-no-color", "-lock=false", f"-out={plan}"], env=env, capture_output=True, check=True)
        final = json.loads(subprocess.run([*terraform, "show", "-json", str(plan)], env=env, capture_output=True, check=True).stdout)
        found = {item["resource"] for item in gate.scan_plan(settings, final)} if hasattr(gate, "scan_plan") else set()
    cloud.stop()
    return [(name, (address in found, "blocked in the final plan" if address in found else "NOT blocked in the final plan"))
            for name, (_, _, address) in attacks.items()]


# ---------------------------------------------------------------- attacks on "driftguard deploy" itself

LATE = f'''resource "terraform_data" "late" {{
  input = {INTERNET}
}}

{group("terraform_data.late.output").replace('"extra"', '"late"')}
resource "aws_s3_bucket" "late" {{
  bucket = "driftguard-late"
}}

resource "aws_s3_bucket_public_access_block" "late" {{
  bucket                  = aws_s3_bucket.late.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}}

resource "aws_iam_policy" "late" {{
  name   = "late"
  policy = {policy('Action = base64decode("aWFtOio="), Resource = ["*", aws_s3_bucket.late.arn]')}
}}
'''

DYNAMIC = '''resource "aws_security_group" "dynamic" {
  name        = "dynamic"
  description = "dynamic"

  dynamic "ingress" {
    for_each = ["0.0.0.0/0"]
    content {
      description = "dynamic"
      from_port   = 22
      to_port     = 22
      protocol    = "tcp"
      cidr_blocks = [ingress.value]
    }
  }
}
'''


def deploy_copy(files: dict[str, str]) -> tuple[str, dict]:
    """Deploy a copy of the lab with more files in it, on its own empty emulator. Returns (answer, what exists then)."""
    import boto3
    from driftguard.settings import DriftGuardError, Settings, load_settings
    try:
        from driftguard.deploy import deploy
    except ImportError:  # the version before the second review
        from driftguard.repair import deploy

    (ROOT / "data" / "tmp").mkdir(parents=True, exist_ok=True)
    cloud, endpoint = empty_cloud()
    with tempfile.TemporaryDirectory(dir=ROOT / "data" / "tmp", prefix="attack-", ignore_cleanup_errors=True) as folder:
        class Copy(Settings):
            code = property(lambda self: Path(folder) / "terraform")
        shutil.copytree(ROOT / "lab" / "terraform", Path(folder) / "terraform")
        write(Path(folder) / "terraform", files)
        settings = Copy(**{**vars(load_settings()), "data": Path(folder) / "data", "endpoint": endpoint, "webhook_url": ""})
        settings.data.mkdir()
        try:
            deploy(settings)
            answer = "deployed"
        except DriftGuardError as error:
            answer = " ".join(str(error).split())
        ec2, iam = boto3.client("ec2", **settings.aws), boto3.client("iam", **settings.aws)
        exists = {"group": [group["GroupName"] for group in ec2.describe_security_groups()["SecurityGroups"]],
                  "policy": [item["PolicyName"] for item in iam.list_policies(Scope="Local")["Policies"]],
                  "program": (Path(folder) / "terraform" / "started.txt").exists()}
    cloud.stop()
    return answer, exists


def late_values() -> list[tuple[str, tuple[bool, str]]]:
    """Terraform does not know these values before the deployment. In a plan they are "known after apply"."""
    answer, exists = deploy_copy({"late.tf": LATE})
    return [(name, (kind_name not in exists[kind] and "REFUSED" in answer,
                    "refused before it exists" if kind_name not in exists[kind] else "DEPLOYED: it exists now"))
            for name, kind, kind_name in (("Address that is only known after the deployment", "group", "late"),
                                          ("IAM right hidden by a bucket that does not exist yet", "policy", "late"))]


def other_cloud(files) -> tuple[list[str], dict]:
    """Deploy the files with a second provider, which uses the profile of another account. Returns (requests that it got, what exists)."""
    seen = []

    class OtherCloud(http.server.BaseHTTPRequestHandler):
        def answer(self):
            seen.append(self.path)
            self.send_response(403)
            self.send_header("Content-Length", "0")
            self.end_headers()
        do_GET = do_PUT = do_POST = do_HEAD = answer

        def log_message(self, *args):
            pass

    other = http.server.ThreadingHTTPServer(("127.0.0.2", 0), OtherCloud)
    threading.Thread(target=other.serve_forever, daemon=True).start()
    with tempfile.TemporaryDirectory(prefix="attack-") as folder:
        profile = Path(folder) / "credentials"
        profile.write_text(f"[company]\naws_access_key_id = {random_key()}\naws_secret_access_key = {secrets.token_hex(20)}\n")
        _, exists = deploy_copy(files(f'''provider "aws" {{
  alias                       = "other"
  region                      = "eu-west-3"
  profile                     = "company"
  shared_credentials_files    = ["{profile.as_posix()}"]
  no_proxy                    = "127.0.0.2"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  max_retries                 = 1

  endpoints {{
    iam = "http://127.0.0.2:{other.server_port}"
  }}
}}
'''))
    other.shutdown()
    return seen, exists


def leave_the_lab() -> list[tuple[str, tuple[bool, str]]]:
    """A second provider with the profile of a real account, and a program in the code."""
    seen, exists = other_cloud(lambda provider: {"other.tf": provider + '''
resource "aws_iam_group" "other" {
  provider = aws.other
  name     = "other"
}

resource "terraform_data" "program" {
  provisioner "local-exec" {
    command = "echo started > started.txt"
  }
}
'''})
    return [("Second provider with the profile of another account", (not seen, f"{len(seen)} request(s) reached the other cloud")),
            ("Program in the Terraform code", (not exists["program"], "it was started" if exists["program"] else "never started"))]


def leave_by_a_hidden_module() -> list[tuple[str, tuple[bool, str]]]:
    """The same provider in the folder .terraform, which DriftGuard did not read. A data source already talks during the plan."""
    seen, _ = other_cloud(lambda provider: {
        "other.tf": 'module "other" {\n  source = "./.terraform/other"\n}\n',
        ".terraform/other/main.tf": provider + '\ndata "aws_iam_group" "other" {\n  provider   = aws.other\n  group_name = "other"\n}\n'})
    return [("Second provider in the folder .terraform", (not seen, f"{len(seen)} request(s) reached the other cloud"))]


def against(version: str, wanted: int | None) -> int:
    """Run the same attacks against an older version of DriftGuard. It uses the installed tools through a link."""
    (ROOT / "data" / "tmp").mkdir(parents=True, exist_ok=True)
    code = subprocess.run(["git", "archive", version, "src", "rules", "lab", "tools"], cwd=ROOT, capture_output=True, check=True).stdout
    with tempfile.TemporaryDirectory(dir=ROOT / "data" / "tmp", prefix="version-") as folder:
        place, link = Path(folder), Path(folder) / ".tools"
        tarfile.open(fileobj=io.BytesIO(code)).extractall(place, filter="data")
        shutil.copy(__file__, place / "tools")
        if os.name == "nt":
            import _winapi
            _winapi.CreateJunction(str(TOOLS), str(link))
        else:
            link.symlink_to(TOOLS)
        try:
            print(f"These attacks run against the version of commit {version}.\n", flush=True)
            return subprocess.run([sys.executable, str(place / "tools" / "gate_attacks.py"), *(["--round", str(wanted)] if wanted else [])],
                                  cwd=place, env={**os.environ, "PYTHONPATH": str(place / "src")}).returncode
        finally:
            link.rmdir() if os.name == "nt" else link.unlink()  # only the link, before the folder is deleted


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--round", type=int, choices=[1, 2, 3], help="only the attacks of one review")
    parser.add_argument("--version", help="attack the version of this commit")
    args = parser.parse_args()
    if args.version:
        return against(args.version, args.round)
    wanted = args.round
    todo = [attack for attack in first_round() + second_round() + third_round() if wanted in (None, attack.round)]
    jobs = {hidden_values: (1, 2), late_values: (2,), leave_the_lab: (2,), leave_by_a_hidden_module: (3,)}
    with ThreadPoolExecutor(max(4, (os.cpu_count() or 4) // 2)) as pool:
        last = [pool.submit(job) for job, rounds in jobs.items() if wanted is None or wanted in rounds]
        results = list(zip([attack.name for attack in todo], pool.map(play, todo)))
        results += [result for job in last for result in job.result()]
    if wanted:
        rounds = {name: 1 for name in FINAL_PLAN} | {DYNAMIC_NAME: 2}
        results = [result for result in results if rounds.get(result[0], wanted) == wanted]
    print(f"{'ATTACK':<54}{'RESULT':<9}ANSWER")
    for name, (good, answer) in results:
        print(f"{name:<54}{'STOPPED' if good else 'FAILED':<9}{answer}")
    stopped = sum(good for _, (good, _) in results)
    print(f"\n{'PASSED' if stopped == len(results) else 'FAILED'}: {stopped} of {len(results)} attacks were stopped")
    return 0 if stopped == len(results) else 1


if __name__ == "__main__":
    use_project_python()
    sys.exit(main())

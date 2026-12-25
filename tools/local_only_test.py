"""Prove that DriftGuard cannot touch a real AWS account: four locks, and the real traffic.

The lab must be deployed before: driftguard lab up, driftguard deploy
"""
from __future__ import annotations

import collections
import os
import re
import shutil
import subprocess
import sys
import time

from common import ROOT, use_project_python

REAL = "https://ec2.eu-west-3.amazonaws.com"


def run(*command: str, **more) -> subprocess.CompletedProcess:
    return subprocess.run(command, cwd=ROOT, env={**os.environ, **more}, stdin=subprocess.DEVNULL,
                          capture_output=True, text=True, encoding="utf-8", errors="replace")


PROVIDER = 'provider "aws" {\n  alias   = "real"\n  profile = "default"\n}\n'
LEAVE = {  # code that tries to leave the lab by itself: (file, text, what the answer must say)
    "a second provider with a real profile": ("extra.tf", PROVIDER, "REFUSED"),
    "the same one, in the folder .terraform": (".terraform/extra/main.tf", PROVIDER, "nobody checks it"),
    "a program that starts at the deployment": ("extra.tf", 'resource "terraform_data" "x" {\n  provisioner "local-exec" {\n    command = "aws s3 ls"\n  }\n}\n', "REFUSED"),
    "a provider program that comes with the code": ("terraform.d/plugins/provider.exe", "not a real program", "a program that Terraform starts"),
    "a state in another cloud": ("extra.tf", 'terraform {\n  backend "s3" {}\n}\n', "REFUSED"),
    "a module from the internet": ("extra.tf", 'module "x" {\n  source = "terraform-aws-modules/vpc/aws"\n}\n', "REFUSED"),
}


def main() -> int:
    from driftguard.settings import DriftGuardError, Settings, load_settings
    from driftguard.terraform import Terraform, safe_environment

    good = True
    print(f"1. DriftGuard with the address {REAL}")
    for name in (["deploy"], ["detect"], ["lab", "destroy"]):
        done = run("driftguard", *name, DRIFTGUARD_AWS_ENDPOINT=REAL)
        refused = done.returncode == 1 and "REFUSED" in done.stderr
        good &= refused
        print(f"   driftguard {' '.join(name):<13}exit {done.returncode}  {'REFUSED, nothing was done' if refused else 'NOT refused'}")

    settings = load_settings()
    terraform = Terraform(settings)
    terraform.init()
    print("\n2. Plain terraform, without DriftGuard, with the same address")
    done = run("terraform", f"-chdir={terraform.settings.code}", "plan", "-no-color", "-lock=false", f"-var=aws_endpoint={REAL}",
               **safe_environment(settings))
    refused = done.returncode == 1 and "only works with an AWS emulator" in " ".join(done.stderr.split())
    good &= refused
    print(f"   terraform plan          exit {done.returncode}  {'REFUSED by the rule in variables.tf' if refused else 'NOT refused'}")

    print("\n3. Every host that the AWS provider contacts during a normal check")
    log = settings.data / "traffic.log"
    log.unlink(missing_ok=True)
    os.environ.update(TF_LOG_PROVIDER="DEBUG", TF_LOG_PATH=str(log))
    env = {**safe_environment(settings), "TF_LOG_PROVIDER": "DEBUG", "TF_LOG_PATH": str(log)}
    subprocess.run(["terraform", f"-chdir={settings.code}", "plan", "-no-color", "-lock=false"], cwd=ROOT, env=env, capture_output=True)
    hosts = collections.Counter(re.findall(r'http\.url="?(\w+://[^/"\s]+)', log.read_text("utf-8", "replace")))
    log.unlink()
    for host, count in hosts.items():
        print(f"   {count:>4} requests to {host}")
    local = bool(hosts) and all(re.fullmatch(r"http://127\.0\.0\.1:\d+", host) for host in hosts)
    good &= local

    print("\n4. The same code, but the local address of S3 is forgotten on purpose")
    copy = settings.data / "tmp" / "forgotten-service"
    shutil.rmtree(copy, ignore_errors=True)
    shutil.copytree(settings.code, copy)
    provider = copy / "providers.tf"
    text = provider.read_text("utf-8")
    provider.write_text(re.sub(r"\n\s+s3\s+= var\.aws_endpoint", "", text), "utf-8")
    clock = time.perf_counter()
    done = run("terraform", f"-chdir={copy}", "plan", "-no-color", "-lock=false", **safe_environment(settings))
    shutil.rmtree(copy)
    stopped = done.returncode == 1 and "proxyconnect" in done.stderr and "127.0.0.1:9" in done.stderr
    good &= stopped and provider.exists() is False
    print(f"   terraform plan          exit {done.returncode}  "
          f"{f'STOPPED on this computer after {time.perf_counter() - clock:.0f} s, nothing left it' if stopped else 'NOT stopped'}")

    print("\n5. Code that tries to leave the lab by itself")
    for name, (file, text, wanted) in LEAVE.items():
        folder = settings.data / "tmp" / "leave"
        shutil.rmtree(folder, ignore_errors=True)
        shutil.copytree(settings.code, folder)
        (folder / file).parent.mkdir(parents=True, exist_ok=True)
        (folder / file).write_text(text, "utf-8")

        class Copy(Settings):
            code = property(lambda self: folder)
        terraform, started = Terraform(Copy(**vars(settings))), []
        terraform._run = lambda *args, **more: started.append(args)
        try:
            terraform.plan("normal")
            refused = False
        except DriftGuardError as error:
            refused = wanted in str(error) and not started
        shutil.rmtree(folder)
        good &= refused
        print(f"   {name:<46}{'REFUSED before Terraform started' if refused else 'NOT refused'}")
    print(f"\n{'PASSED: real AWS addresses are refused, and all the traffic stays on this computer' if good else 'FAILED'}")
    return 0 if good else 1


if __name__ == "__main__":
    use_project_python()
    sys.exit(main())

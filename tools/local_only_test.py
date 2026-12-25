"""Prove that DriftGuard cannot touch a real AWS account: three locks, and the real traffic."""
from __future__ import annotations

import collections
import os
import re
import subprocess
import sys

from common import ROOT, use_project_python

REAL = "https://ec2.eu-west-3.amazonaws.com"


def run(*command: str, **more) -> subprocess.CompletedProcess:
    return subprocess.run(command, cwd=ROOT, env={**os.environ, **more}, stdin=subprocess.DEVNULL,
                          capture_output=True, text=True, encoding="utf-8", errors="replace")


def main() -> int:
    from driftguard.settings import load_settings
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

    print("\n3. Every host that Terraform contacts during a normal check")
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
    print(f"\n{'PASSED: real AWS addresses are refused, and all the traffic stays on this computer' if good else 'FAILED'}")
    return 0 if good else 1


if __name__ == "__main__":
    use_project_python()
    sys.exit(main())

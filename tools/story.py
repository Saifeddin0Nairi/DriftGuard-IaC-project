"""The whole story, from zero, with the real commands. Every step is checked.

    python tools/story.py                 one run
    python tools/story.py --runs 2        two separate runs, at the same time

Each run has its own empty AWS emulator and its own empty data folder (data/story-1, ...), so
your lab is not touched and the runs cannot help each other. The alert goes to n8n when .env has its address and the webhook secret,
else to a small stand-in server. The output says which one answered.

A script plays the two humans of the story: the person who opens SSH, and the person who
approves the repair.
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

from common import ROOT, empty_cloud, use_project_python


class Story:
    def __init__(self, folder: str, soar: str):
        from driftguard.settings import load_settings

        self.data, self.number = ROOT / "data" / folder, 0
        for item in self.data.glob("*") if self.data.exists() else []:
            if item.name != ".terraform":  # only the downloaded provider is kept
                shutil.rmtree(item) if item.is_dir() else item.unlink()
        self.cloud, endpoint = empty_cloud()
        self.env = {**os.environ, "DRIFTGUARD_DATA": str(self.data), "DRIFTGUARD_AWS_ENDPOINT": endpoint}
        settings = load_settings()
        real = bool(settings.webhook_url and (settings.webhook_secret or settings.vault_url))
        if soar == "stand-in" or (soar == "auto" and not real):
            import soar_stand_in
            secret = secrets.token_hex(16)
            server = soar_stand_in.start(0, secret)
            self.env.update(DRIFTGUARD_WEBHOOK_URL=f"http://127.0.0.1:{server.server_port}/webhook/driftguard-alert",
                            DRIFTGUARD_WEBHOOK_SECRET=secret, DRIFTGUARD_VAULT_URL="")

    def step(self, title: str, *command: str, wanted: int, contains: str = "") -> str:
        """Run one command. Stop the story if the exit code or the text is not the wanted one."""
        self.number += 1
        clock = time.perf_counter()
        done = subprocess.run(command, cwd=ROOT, env=self.env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
        good = done.returncode == wanted and contains in done.stdout
        shown = " ".join("python" if part == sys.executable else part for part in command)
        print(f"{self.number}. {title:<52}{'OK' if good else 'FAILED':<7}exit {done.returncode}  "
              f"{time.perf_counter() - clock:5.1f} s", flush=True)
        print(f"      > {shown}", flush=True)
        if not good:
            print(done.stdout)
            raise RuntimeError(f"FAILED at step {self.number}: wanted exit code {wanted} and the text {contains!r}")
        return done.stdout

    def ssh_is_open(self) -> bool:
        """Ask the cloud itself, not DriftGuard."""
        import boto3
        ec2 = boto3.client("ec2", endpoint_url=self.env["DRIFTGUARD_AWS_ENDPOINT"], region_name="eu-west-3",
                           aws_access_key_id="testing", aws_secret_access_key="testing")
        groups = ec2.describe_security_groups(Filters=[{"Name": "group-name", "Values": ["driftguard-admin"]}])
        return "0.0.0.0/0" in json.dumps(groups["SecurityGroups"][0]["IpPermissions"])

    def fact(self, text: str, true: bool) -> None:
        print(f"      {'checked in the cloud: ' if true else 'WRONG: '}{text}")
        if not true:
            raise RuntimeError(f"FAILED: {text}")

    def run(self) -> None:
        self.step("Safe code passes the gate, the lab is deployed", "driftguard", "deploy", wanted=0, contains="Gate: PASSED")
        self.step("The first check is clean", "driftguard", "detect", wanted=0, contains="RESULT: CLEAN")
        self.step("Somebody opens SSH to 0.0.0.0/0 by hand", sys.executable, "tools/manual_change.py", "open-ssh", wanted=0)
        self.fact("SSH is open to the internet", self.ssh_is_open())
        text = self.step("The next check finds it: critical, alert sent", "driftguard", "detect", wanted=2, contains="CRITICAL")
        answer = [line.strip() for line in text.splitlines() if " answered: " in line]
        if not answer or "approval_required" not in answer[0]:
            print(text)
            raise RuntimeError("FAILED: the alert was not delivered")
        print(f"      {answer[0]}")
        self.step("A repair without approval is refused", "driftguard", "repair", "INC-0001", wanted=1, contains="REFUSED")
        self.fact("nothing was repaired, SSH is still open", self.ssh_is_open())
        self.step("A human approves (played by this script)", "driftguard", "approve", "INC-0001", "--by", "story-script",
                  "--yes", wanted=0, contains="APPROVED")
        self.step("Terraform restores the safe rule", "driftguard", "repair", "INC-0001", wanted=0, contains="REPAIRED")
        self.fact("SSH is closed to the internet", not self.ssh_is_open())
        self.step("The next check is clean", "driftguard", "detect", wanted=0, contains="RESULT: CLEAN")

def one_run(folder: str, soar: str) -> bool:
    started = time.perf_counter()
    story = Story(folder, soar)
    print("From zero: empty cloud, no state, no incident", flush=True)
    try:
        story.run()
        print(f"PASSED in {time.perf_counter() - started:.0f} s", flush=True)
        return True
    except RuntimeError as error:
        print(error, flush=True)
        return False
    finally:
        story.cloud.stop()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--runs", type=int, default=1)
    parser.add_argument("--soar", choices=["auto", "n8n", "stand-in"], default="auto")
    parser.add_argument("--folder", default="story-1", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.runs == 1:
        return 0 if one_run(args.folder, args.soar) else 1
    # One program per run. Moto keeps its cloud in the memory of the program: two emulators in
    # the same program would share the same resources.
    programs = [subprocess.Popen([sys.executable, __file__, "--soar", args.soar, "--folder", f"story-{number}"], cwd=ROOT,
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8")
                for number in range(1, args.runs + 1)]
    with ThreadPoolExecutor() as pool:
        texts = list(pool.map(lambda program: program.communicate()[0], programs))
    for number, text in enumerate(texts, 1):
        print(f"RUN {number}\n{text}")
    passed = sum(program.returncode == 0 for program in programs)
    print(f"{'PASSED' if passed == args.runs else 'FAILED'}: {passed} of {args.runs} complete runs from zero")
    return 0 if passed == args.runs else 1


if __name__ == "__main__":
    use_project_python()
    sys.exit(main())

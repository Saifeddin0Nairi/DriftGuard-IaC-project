"""Record the evidence again, in the right order, with the real commands.

    python tools/record_all.py gate          one group
    python tools/record_all.py               every group

A step without a name only prepares the next one: it is run but not recorded. The steps of a
group marked "together" do not depend on each other and run at the same time.
"""
from __future__ import annotations

import shlex
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

from common import ROOT, project_env, use_project_python



GROUPS = {
    "gate": ("together", [
        ("01_versions", 0, "Every tool is installed in its pinned version and its checksum is verified", 0,
         "python tools/bootstrap.py --check"),
        ("03_scan_safe", 1, "Safe code passes the gate (exit code 0)", 0, "driftguard scan"),
        ("04_scan_unsafe", 1, "Unsafe code is blocked, with a reason for each problem (exit code 1)", 1,
         "driftguard scan examples/unsafe"),
        ("05_scan_secret", 1, "A leaked key is blocked, and the key is never stored in the repository", 1,
         "python tools/leak_demo.py"),
        ("06_ansible_run", 1, "The hardening playbook is lint-clean, works on a new server, and is idempotent", 0,
         "python tools/ansible_test.py"),
    ]),
    "detector": ("in order", [
        ("", 0, "", 0, "python tools/reset_lab.py"),
        ("10_lab_up", 2, "The local AWS emulator starts", 0, "driftguard lab up"),
        ("11_code_not_deployed", 2, "Second possible answer: the code is not deployed yet (exit code 3)", 3, "driftguard detect"),
        ("12_deploy", 2, "The gate passes, then the lab is deployed", 0, "driftguard deploy"),
        ("13_detect_clean", 2, "First possible answer: clean (exit code 0)", 0, "driftguard detect"),
        ("14_ten_clean_checks", 2, "Ten clean checks give no false alert", 0, "driftguard watch --every 1s --count 10"),
        ("15_local_only", 2, "Real AWS addresses are refused and all the traffic stays on this computer", 0,
         "python tools/local_only_test.py"),
        ("16_manual_change", 2, "Somebody opens SSH to the internet by hand", 0, "python tools/manual_change.py open-ssh"),
        ("17_detect_open_ssh", 2, "Third possible answer: drift. Open SSH is critical (exit code 2)", 2, "driftguard detect --no-alert"),
        ("", 0, "", 0, "python tools/manual_change.py public-bucket admin-policy shadow-group"),
        ("18_detect_other_changes", 2, "A public bucket, a changed IAM policy and a hidden security group are found too", 2,
         "driftguard detect --no-alert"),
        ("", 0, "", 0, "docker restart driftguard-moto-1"),
        ("", 0, "", 0, "driftguard lab up"),
        ("19_lab_not_running", 2, "Fourth possible answer: the emulator restarted. One clear message, not twenty alerts", 4,
         "driftguard detect"),
    ]),
    "baseline": ("together", [
        ("20_baseline_before_after", 2, "Before and after: the baseline removes the false alerts after a deployment", 0,
         "python tools/baseline_demo.py"),
    ]),
}


def record(step: tuple, index: bool) -> bool:
    name, phase, proves, expected, command = step
    if not name:
        done = subprocess.run(shlex.split(command), cwd=ROOT, env=project_env(), capture_output=True, shell=False)
        print(f"{'(prepare)':<28}{command}", flush=True)
        return done.returncode in (0, 2)
    done = subprocess.run(
        [sys.executable, "tools/evidence.py", "run", name, "--phase", str(phase), "--proves", proves, "--expect",
         str(expected), *([] if index else ["--no-index"]), "--", *shlex.split(command)],
        cwd=ROOT, env=project_env(), capture_output=True, text=True, encoding="utf-8")
    print((done.stdout or done.stderr).strip(), flush=True)
    return done.returncode == 0


def main() -> int:
    wanted = sys.argv[1:] or list(GROUPS)
    good = True
    for name in wanted:
        order, steps = GROUPS[name]
        if order == "together":
            with ThreadPoolExecutor() as pool:
                good &= all(list(pool.map(lambda step: record(step, index=False), steps)))
        else:
            for step in steps:
                if not record(step, index=True):
                    print(f"STOP: {step[4]} did not give the wanted result")
                    good = False
                    break
    subprocess.run([sys.executable, "tools/evidence.py", "index"], cwd=ROOT, env=project_env())
    return 0 if good else 1


if __name__ == "__main__":
    use_project_python()
    sys.exit(main())

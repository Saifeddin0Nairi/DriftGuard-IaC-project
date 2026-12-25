"""Record the evidence again, in the right order, with the real commands.

    python tools/record_all.py gate          one group
    python tools/record_all.py 03 04         only these steps, if they need no preparation
    python tools/record_all.py               every group

A step without a name only prepares the next one: it is run but not recorded. The steps of a
group marked "together" do not depend on each other and run at the same time. A command that
starts with "browser" takes a real screenshot of a web page.

Not recorded again here, on purpose: 06 and 27 show the state before a fix, and 29 is the
measurement (python tools/measure.py, about 8 minutes on a quiet computer).
"""
from __future__ import annotations

import shlex
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

from common import ROOT, project_env, use_project_python


def prepare(command: str) -> tuple:
    return "", 0, "", 0, command


KIBANA = ("http://127.0.0.1:5602/app/discover#/?_g=(filters:!(),time:(from:now-6h,to:now))&_a=(columns:!(event.severity,rule.name,"
          "driftguard.resource,driftguard.change),dataSource:(dataViewId:driftguard,type:dataView),filters:!(),interval:auto,"
          "query:(language:kuery,query:'event.kind:alert'),sort:!(!('@timestamp',desc)))")

GROUPS = {
    "gate": ("together", [
        ("01_versions", 0, "Every tool is installed in its pinned version and its checksum is verified", 0,
         "python tools/bootstrap.py --check"),
        ("02_scan_safe", 1, "Safe code passes the gate (exit code 0)", 0, "driftguard scan"),
        ("03_scan_unsafe", 1, "Unsafe code is blocked, with a reason for each problem (exit code 1)", 1,
         "driftguard scan examples/unsafe"),
        ("04_scan_secret", 1, "A leaked key is blocked, and the key is never stored in the repository", 1,
         "python tools/leak_demo.py"),
        ("05_ansible_run", 1, "The hardening playbook is lint-clean, works on a new server, and is idempotent", 0,
         "python tools/ansible_test.py"),
    ]),
    "attacks": ("in order", [
        ("07_gate_attacks_after", 1, "After two reviews and a last look: 55 attacks, and every one is stopped", 0, "python tools/gate_attacks.py"),
        ("37_second_review_before", 7, "Before the second review: its 24 new attacks on the version of commit f0f0a68. 23 of them worked "
         "(useful failure)", 1, "python tools/gate_attacks.py --round 2 --version f0f0a68"),
        ("40_last_look_before", 7, "Before the last look: its 5 new attacks on the version of commit 3b33e0c. All of them worked (useful failure)", 1,
         "python tools/gate_attacks.py --round 3 --version 3b33e0c"),
    ]),
    "detector": ("in order", [
        prepare("python tools/reset_lab.py"),
        prepare("driftguard lab up"),
        ("08_code_not_deployed", 2, "First possible answer: the code is not deployed yet (exit code 3)", 3, "driftguard detect"),
        ("09_deploy", 2, "The gate passes, then the lab is deployed", 0, "driftguard deploy"),
        ("10_detect_clean", 2, "Second possible answer: clean (exit code 0)", 0, "driftguard detect"),
        ("11_ten_clean_checks", 2, "Ten clean checks give no false alert", 0, "driftguard watch --every 1s --count 10"),
        ("12_local_only", 2, "Real AWS addresses are refused, code that tries to leave the lab too, and all the traffic stays on this computer", 0,
         "python tools/local_only_test.py"),
        ("13_manual_change", 2, "Somebody opens SSH to the internet by hand", 0, "python tools/manual_change.py open-ssh"),
        ("14_detect_open_ssh", 2, "Third possible answer: drift. Open SSH is critical (exit code 2)", 2, "driftguard detect --no-alert"),
        prepare("python tools/manual_change.py public-bucket admin-policy default-group shadow-group"),
        ("15_detect_other_changes", 2, "A public bucket, a changed IAM policy, the default group and a hidden group are found too", 2,
         "driftguard detect --no-alert"),
        prepare("docker restart driftguard-moto-1"),
        prepare("driftguard lab up"),
        ("16_lab_not_running", 2, "Fourth possible answer: the emulator restarted. One clear message, not twenty alerts", 4,
         "driftguard detect"),
        ("17_baseline_before_after", 2, "Before and after: the baseline removes the false alerts after a deployment", 0,
         "python tools/baseline_demo.py"),
    ]),
    "response": ("in order", [
        prepare("python tools/reset_lab.py"),
        prepare("driftguard lab up"),
        prepare("driftguard deploy"),
        prepare("python tools/n8n_container_test.py --preview"),
        ("18_n8n_canvas", 3, "The workflow in the real editor of n8n 2.44.7 (preview mode, no account). The red mark means that the "
         "exported file contains no credential", 0, "browser --url http://127.0.0.1:5680/workflows/demo --n8n-workflow "
         "soar/driftguard-alert.workflow.json --size 1680x940 --settle 4"),
        prepare("python tools/n8n_container_test.py --stop"),
        ("19_n8n_workflow", 3, "On a real n8n of the same version (throwaway container), the workflow gives the right decisions "
         "and refuses bad requests", 0, "python tools/n8n_container_test.py --keep"),
        prepare("python tools/manual_change.py open-ssh"),
        ("20_alert_to_n8n", 3, "The alert reaches n8n, which answers with a decision and a ticket", 2, "driftguard detect"),
        ("21_n8n_execution", 3, "What n8n really did for this alert, node by node", 0,
         "python tools/n8n_container_test.py --show INC-0001"),
        ("22_repair_refused", 3, "Without approval nothing is repaired (exit code 1)", 1, "driftguard repair INC-0001"),
        ("23_approve", 3, "Approval of exactly this change (here the recording script plays the human)", 0,
         "driftguard approve INC-0001 --by evidence-script --yes"),
        ("24_repair", 3, "Terraform restores the safe rule", 0, "driftguard repair INC-0001"),
        ("25_detect_clean_again", 3, "The next check is clean", 0, "driftguard detect"),
        prepare("python tools/manual_change.py copy-bucket"),
        prepare("driftguard detect"),
        prepare("driftguard approve INC-0002 --by evidence-script --yes"),
        ("26_repair_limit", 3, "A change that Terraform cannot undo is said clearly, and the incident stays open", 1,
         "driftguard repair INC-0002"),
        prepare("python tools/manual_change.py stop-copy"),
        prepare("driftguard detect"),
        # more history for the dashboard: other changes, their repair, and clean checks
        prepare("python tools/manual_change.py public-bucket admin-policy"),
        prepare("driftguard detect"),
        prepare("driftguard approve INC-0003 --by evidence-script --yes"),
        prepare("driftguard repair INC-0003"),
        prepare("driftguard watch --every 1s --count 6"),
        prepare("python tools/manual_change.py shadow-group"),
        prepare("driftguard detect"),
        prepare("driftguard dashboard"),
        ("31_dashboard", 6, "The local dashboard, made from the events of these tests", 0,
         "browser --file data/dashboard.html --size 960x900 --full"),
        ("30_vault_rotation", 6, "The webhook secret comes from Vault, and it is changed without touching the code", 0,
         "python tools/vault_demo.py"),
        prepare("python tools/siem_demo.py up"),
        ("32_kibana", 6, "The same alerts in Kibana, with ECS field names and without any translation", 0,
         f"browser --url \"{KIBANA}\" --size 1500x820 --wait-for '[data-test-subj=\"docTableExpandToggleColumn\"]' --settle 4"),
        prepare("python tools/siem_demo.py down"),
        prepare("python tools/n8n_container_test.py --stop"),
    ]),
    "story": ("in order", [
        ("28_story_twice", 3, "After the fix: the whole story runs twice from zero, and SSH is checked in the cloud itself", 0,
         "python tools/story.py --runs 2"),
    ]),
    "workflows": ("in order", [
        ("33_workflow_steps", 6, "actionlint finds no error, and the steps of both GitHub workflows pass in a local Ubuntu "
         "container (they have not run on GitHub yet)", 0, "python tools/workflow_test.py"),
    ]),
    "own_n8n": ("in order", [  # needs the address and an API key of your own n8n in .env
        prepare("python tools/n8n_container_test.py --stop"),  # or the throwaway one would answer in its place
        ("34_own_n8n_install", 3, "The installer adds the secret and the workflow to the author's own n8n, with the API of n8n", 0,
         "driftguard soar install"),
        ("35_own_n8n_story", 3, "The whole story from zero, and the author's own n8n handles the alert", 0, "python tools/story.py"),
        prepare("python tools/reset_lab.py"),
        prepare("driftguard lab up"),
        prepare("driftguard deploy"),
        prepare("python tools/manual_change.py open-ssh"),
        prepare("driftguard detect"),
        ("36_own_n8n_execution", 3, "What the author's own n8n did for an alert, node by node, read with the API of n8n", 0,
         "driftguard soar show INC-0001"),
    ]),
    "final": ("in order", [
        ("38_unit_tests", 7, "All unit tests pass", 0, "pytest"),
        ("39_final_check", 7, "The final check of the whole project", 0, "python tools/final_check.py"),
    ]),
}


def record(step: tuple, index: bool) -> bool:
    name, phase, proves, expected, command = step
    words = shlex.split(command)
    if not name:
        done = subprocess.run(words, cwd=ROOT, env=project_env(), capture_output=True)
        print(f"{'(prepare)':<28}{command}  [{done.returncode}]", flush=True)
        return done.returncode in (0, 2)  # 2 = drift, which is wanted here
    about = [name, "--phase", str(phase), "--proves", proves]
    if words[0] == "browser":
        order = ["page", *about, *words[1:]]
    else:
        order = ["run", *about, "--expect", str(expected), *([] if index else ["--no-index"]), "--", *words]
    done = subprocess.run([sys.executable, "tools/evidence.py", *order], cwd=ROOT, env=project_env(), capture_output=True,
                          text=True, encoding="utf-8")
    print((done.stdout or done.stderr).strip(), flush=True)
    return done.returncode == 0


def main() -> int:
    wanted = sys.argv[1:] or list(GROUPS)
    numbers = [name for name in wanted if name.isdigit()]
    if numbers:
        steps = [step for _, group in GROUPS.values() for step in group if step[0][:2] in numbers]
        GROUPS["chosen"], wanted = ("together", steps), ["chosen"]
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

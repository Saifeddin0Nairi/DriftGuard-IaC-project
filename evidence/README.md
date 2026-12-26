# Evidence

Every result of DriftGuard has a recording here: 40 in total, made on 25 December 2026 on the author's computer. This page
explains what each one shows and how it works. [INDEX.md](INDEX.md) is the raw list, with the SHA-256 of every file.

- **picture** is the output as an image, drawn from the saved text. Only 18, 31 and 32 are screenshots of a web page.
- **text** is the saved output, with the command, the time and the exit code.
- A row that says *as designed* is a command that must end with a code other than 0 at this point.
- A row that says *before a fix* is a real failure. It was kept, next to the result after the fix.

A pipeline only reads the exit code of a command, so every answer has its own number:

| Command | 0 | 1 | 2 | 3 | 4 |
|---|---|---|---|---|---|
| `driftguard scan` | passed | blocked | no answer possible | | |
| `driftguard detect` | clean | error | drift | code not deployed | lab not running |

## The computer

| | What it shows | Output |
|---|---|---|
| 01 | **Every tool has a fixed version.** `bootstrap.py --check` calculates the SHA-256 of each downloaded tool again and compares it with the value that the project published. Then it asks the tool for its version. Checkov is a set of Python packages: the hash of each package is checked when it is installed. Everything stays in the folder `.tools`, without administrator rights. | [picture](01_versions.png)<br>[text](01_versions.log) |

## Before the deployment: the gate

`driftguard scan` starts two scanners at the same time. Checkov reads the Terraform and Ansible code, and Gitleaks looks for
secrets. These results block a deployment: 16 checks of Checkov and 3 rules for Ansible ([`gate.yml`](../rules/gate.yml)),
7 rules of DriftGuard ([`severity.yml`](../rules/severity.yml)), and every secret. All other results are only reported.

| | What it shows | Output |
|---|---|---|
| 02 | **Safe code passes.** The gate reads the folder `lab`: 59 checks pass, nothing blocks and there is no secret. The exit code 0 lets a pipeline continue. Nine results are only reported, for example the missing access log of the bucket (`CKV_AWS_18`). One value is "not visible in the code": the policy of the bucket contains the ARN of a bucket that does not exist yet. The deployment checks it later, in the final plan. | [picture](02_scan_safe.png)<br>[text](02_scan_safe.log) |
| 03 | **Unsafe code is blocked**, *as designed* (exit code 1). The folder `examples/unsafe` contains mistakes on purpose. The gate stops on 13 of them: open ports, a public bucket, administrator rights, unprotected downloads. Each line gives the check, the place in the code and the reason. See [figure 7](#figure-7-the-unsafe-example-is-blocked). | [picture](03_scan_unsafe.png)<br>[text](03_scan_unsafe.log) |
| 04 | **A leaked key is found**, *as designed* (exit code 1). The script writes a random key, in the form of an AWS key, in a temporary copy of the code. Gitleaks finds the identifier by its form (line 44), and the secret part by its name and its randomness (line 45). The output gives the file and the line, never the key. The copy is deleted at the end, so no fake key is in git. | [picture](04_scan_secret.png)<br>[text](04_scan_secret.log) |
| 05 | **The Ansible playbook works.** `ansible-lint` finds nothing with its strictest profile, `production`. Then the playbook runs twice on a new Debian container. The first run changes 4 things and the second changes nothing: it is idempotent, so it can run again at any time. At the end, `sshd -T` prints the settings that the SSH server really uses: no root login, no passwords, 3 tries. | [picture](05_ansible_run.png)<br>[text](05_ansible_run.log) |

## Attacks on the gate

`python tools/gate_attacks.py` tries to bring dangerous code or a secret past DriftGuard in 55 ways, with the real Checkov,
Gitleaks and Terraform. The "other cloud" in the output is a small server on the same computer, and every key is random and
opens nothing.

| | What it shows | Output |
|---|---|---|
| 06 | **First round**, *before a fix*. 26 attacks on the version of commit `3a2746f`, and 13 of them work. A file or a variable could switch a check off (`.checkov.yaml`, `CKV_SKIP_CHECK`, `.gitleaksignore`). A simple password was not seen. The last six attacks also passed the check of the final plan, for example `0.0.0.0/0` hidden in `base64decode()`, or the internet written as two halves (`0.0.0.0/1` and `128.0.0.0/1`). | [picture](06_gate_attacks_before.png)<br>[text](06_gate_attacks_before.log) |
| 37 | **Second round**, *before a fix*. A code review gave 24 new attacks on commit `f0f0a68`, and 23 of them work. A folder named `checkov` in the scanned code was started instead of the real program. Checkov skipped a playbook with an encrypted value, without a message. Gitleaks found nothing in a UTF-16 file, a format that Windows PowerShell writes. The last four are the most serious: two unsafe resources were deployed, a request reached the other cloud, and a program in the Terraform code was started. | [picture](37_second_review_before.png)<br>[text](37_second_review_before.log) |
| 40 | **Last look**, *before a fix*. 5 attacks on the corrections themselves (commit `3b33e0c`), and all of them work. They use places that Terraform reads and the gate did not: a hidden folder, `node_modules`, the list of modules in `.terraform`, a provider program delivered with the code, and a second provider in the same folder `.terraform`, which sent 2 requests to the other cloud. | [picture](40_last_look_before.png)<br>[text](40_last_look_before.log) |
| 07 | **After the fixes: 55 of 55 attacks are stopped.** The same attacks on the present code. The last column tells which lock worked, see the next table. | [picture&nbsp;1](07_gate_attacks_after_part1.png)<br>[picture&nbsp;2](07_gate_attacks_after_part2.png)<br>[text](07_gate_attacks_after.log) |

| Answer in 07 | What stopped the attack |
|---|---|
| `exit 1 blocked` | A rule found the danger in the code. |
| `exit 2 refused, never "passed"` | The gate could not read everything, so it does not say "passed". |
| `blocked in the final plan` | The code hides the value, but Terraform has calculated it in the final plan. |
| `refused before it exists` | The value is only known after a deployment. DriftGuard deploys the other resources, makes a new plan, sees the value and stops. |
| `0 request(s) reached the other cloud`, `never started` | The code was refused before Terraform started. |

## After the deployment: the detector

One check (`driftguard detect`) runs two Terraform plans at the same time. The first one, with `-refresh-only`, compares the
state (what Terraform remembers) with the cloud: a difference is a manual change. The second one compares the code with the
cloud: a difference is code that is not deployed. DriftGuard also asks the AWS API for every network, security group, bucket,
role and user, because Terraform does not see a resource that it did not create.

| | What it shows | Output |
|---|---|---|
| 08 | **Nothing is deployed yet**, *as designed* (exit code 3). The code describes 13 resources and the cloud has none of them. Nobody changed anything by hand, so this is not drift: there is no incident and no alert. | [picture](08_code_not_deployed.png)<br>[text](08_code_not_deployed.log) |
| 09 | **The first deployment.** The gate, then Terraform in two steps, then the baseline. See [figure 4](#figure-4-a-first-deployment-in-two-steps). | [picture](09_deploy.png)<br>[text](09_deploy.log) |
| 10 | **A clean check.** Code, state and cloud are the same (exit code 0, 9.5 seconds). A clean result is written in the events file too, because silence must not look like safety. | [picture](10_detect_clean.png)<br>[text](10_detect_clean.log) |
| 11 | **Ten checks without a false alert.** `driftguard watch` repeats the check. The answer is "clean" ten times, after 8.4 to 9.0 seconds each, and no alert is sent. | [picture](11_ten_clean_checks.png)<br>[text](11_ten_clean_checks.log) |
| 12 | **Nothing leaves the computer.** Five tests of the locks that keep DriftGuard away from a real AWS account. See [figure 11](#figure-11-the-locks-and-the-real-traffic). | [picture](12_local_only.png)<br>[text](12_local_only.log) |
| 13 | **A manual change.** The script calls the AWS API with boto3, like a person who clicks in the AWS console. Port 22 (SSH) of the group `driftguard-admin` is now open to `0.0.0.0/0`, the whole internet. Terraform did not do it, so its state still says that the port is closed. | [picture](13_manual_change.png)<br>[text](13_manual_change.log) |
| 14 | **The change is found**, *as designed* (exit code 2). The rule `DG-NET-01` gives the severity critical, because an administration port is open to everybody. The output gives the resource, what was added, why it is dangerous, and if Terraform can restore the code. The incident INC-0001 is opened and waits for a human. The option `--no-alert` keeps n8n out of this test. | [picture](14_detect_open_ssh.png)<br>[text](14_detect_open_ssh.log) |
| 15 | **Seven dangerous changes in one check**, *as designed* (exit code 2). The port of 14 is still open, and there are six new changes: SSH in the default group, every right in the policy of the role (`Allow * on *`), the policy `AdministratorAccess`, a bucket that anyone can read, the public access block deleted, and a group `quick-test` that is not in the code. Terraform can restore six of the seven. The group `quick-test` must be removed by hand, because Terraform has no code for it. | [picture](15_detect_other_changes.png)<br>[text](15_detect_other_changes.log) |
| 16 | **The emulator was restarted**, *as designed* (exit code 4). Moto keeps its cloud in memory, so a restart empties it. Each start also creates a default network with a new identifier, and DriftGuard remembers the old one. That is how it can answer "restarted" and does not report 13 deleted resources. | [picture](16_lab_not_running.png)<br>[text](16_lab_not_running.log) |
| 17 | **Why a baseline is needed.** AWS fills in values that the code does not set. Right after a deployment, `terraform plan -refresh-only` shows five differences, although nobody changed anything. These would be five false alerts. DriftGuard stores the values at the end of the deployment, after a check that AWS filled in each of them. The same plan is then empty (exit code 0). | [picture](17_baseline_before_after.png)<br>[text](17_baseline_before_after.log) |

## The answer: alert, approval and repair

In 19 to 26, the alerts go to a real n8n in a container that is deleted after the tests.

| | What it shows | Output |
|---|---|---|
| 18 | **The workflow in n8n**, a screenshot of the real editor (n8n 2.44.7). See [figure 10](#figure-10-the-workflow-in-n8n). | [picture](18_n8n_canvas.png)<br>[text](18_n8n_canvas.log) |
| 19 | **Nine requests to the workflow.** Critical and high need an approval (P1 and P2), medium becomes a ticket (P3), low is only written down (P4). An unknown severity, an alert without a finding, and a request that is not an alert get HTTP 400. Without the right secret in the header, the answer is HTTP 403 and the workflow does not start. | [picture](19_n8n_workflow.png)<br>[text](19_n8n_workflow.log) |
| 20 | **The alert and the decision**, *as designed* (exit code 2). SSH is open again, and this time the alert goes to n8n. See [figure 14](#figure-14-what-the-analyst-reads). | [picture](20_alert_to_n8n.png)<br>[text](20_alert_to_n8n.log) |
| 21 | **What n8n did with this alert.** The script reads execution 8 in the database of n8n. Six nodes ran one after the other, each in 6 milliseconds or less. The last two lines are what n8n received and what it decided: the same as on the side of DriftGuard. The ticket N8N-8 is the number of the execution, so every ticket can be found again. | [picture](21_n8n_execution.png)<br>[text](21_n8n_execution.log) |
| 22 | **No repair without an approval**, *as designed* (exit code 1). See [figure 9](#figure-9-without-an-approval-nothing-is-repaired). | [picture](22_repair_refused.png)<br>[text](22_repair_refused.log) |
| 23 | **The approval.** The command shows what will be undone. Then it stores the name, the time and a SHA-256 fingerprint of these exact changes. Another change has another fingerprint, so an old approval is worth nothing for it. The name `evidence-script` says that a script played the human here. | [picture](23_approve.png)<br>[text](23_approve.log) |
| 24 | **The repair**, in 47 seconds. DriftGuard checks the lab again and makes a plan for the resource of the incident only (`-target`). It refuses if something changed after the approval, or if the plan contains anything else than the old value. After the repair, it checks the whole lab one more time. | [picture](24_repair.png)<br>[text](24_repair.log) |
| 25 | **Clean again.** The next check finds no difference (exit code 0). | [picture](25_detect_clean_again.png)<br>[text](25_detect_clean_again.log) |
| 26 | **What Terraform cannot repair**, *as designed* (exit code 1). Somebody added a replication to the bucket, so every new file is copied to another account. The code says nothing about replication, and Terraform has nothing to restore. DriftGuard names the setting, ends with an error, and keeps the incident open until a human has removed the change. | [picture](26_repair_limit.png)<br>[text](26_repair_limit.log) |

## The whole story, from zero

`python tools/story.py` plays eight steps on an empty cloud: deploy, clean check, manual change, critical alert, repair
refused, approval, repair, clean check. After steps 3, 5 and 7 it asks the cloud itself if SSH is open, and does not rely on
the output of DriftGuard. In 28 and 34 to 36, the alerts go to the author's own n8n, in a virtual machine.

| | What it shows | Output |
|---|---|---|
| 27 | **Two stories at the same time**, *before a fix* (exit code 1). Moto keeps its cloud in the memory of the program, and both runs were in one program, so they shared one cloud. Run 1 saw the groups of run 2 and called them "not in the code". Run 2 could not create its role and its bucket, because the names were taken (HTTP 409). | [picture](27_story_before_fix.png)<br>[text](27_story_before_fix.log) |
| 28 | **The same test after the fix: 2 of 2 runs pass.** Each run is now a program of its own, with its own cloud and its own data folder. All eight steps are OK in both, in 176 and 184 seconds. | [picture](28_story_twice.png)<br>[text](28_story_twice.log) |
| 34 | **Installation in the author's own n8n.** `driftguard soar install` uses the API of n8n. It creates or updates one credential and one workflow, then publishes the workflow. It refuses to write an item whose name does not start with "DriftGuard", so the other workflows stay as they are. | [picture](34_own_n8n_install.png)<br>[text](34_own_n8n_install.log) |
| 35 | **The story with this n8n: 8 of 8 steps**, in 153 seconds. DriftGuard sends the alert and reads the decision in the same HTTP answer. n8n never has to contact the computer of DriftGuard, so no port is opened there. | [picture](35_own_n8n_story.png)<br>[text](35_own_n8n_story.log) |
| 36 | **An alert, seen by n8n.** `driftguard soar show` reads execution 138 with the API of n8n: the six nodes that ran, the alert that came in and the decision that went out. | [picture](36_own_n8n_execution.png)<br>[text](36_own_n8n_execution.log) |

## How fast it is

| | What it shows | Output |
|---|---|---|
| 29 | **Ten measured runs.** A check starts every 30 seconds, and the script opens port 22 or 3389 at a random moment. The clock starts when the cloud has accepted the change and stops when n8n has answered. The median is 21.1 seconds and the longest time 32.6 seconds. One check takes 11.9 seconds and one scan 4.1 seconds (medians). Every value is in [`metrics.json`](../results/metrics.json). These are results of one computer with a local emulator, not a promise for a real AWS account. | [picture](29_metrics.png)<br>[text](29_metrics.log) |

## Secrets, dashboards and pipelines

| | What it shows | Output |
|---|---|---|
| 30 | **The secret is in Vault, and it can be changed.** No setting of DriftGuard contains the secret of the webhook. Its token for Vault lives one hour and can only read this one secret: to change it, to read another one or to make a new token gives HTTP 403. Then the secret is changed. With the new value in n8n only, the alert is refused. With the new value in Vault too, the next alert works, without a restart. | [picture](30_vault_rotation.png)<br>[text](30_vault_rotation.log) |
| 31 | **The dashboard of DriftGuard**, a screenshot. See [figure 12](#figure-12-the-dashboard). | [picture](31_dashboard.png)<br>[text](31_dashboard.log) |
| 32 | **The same events in Kibana**, a screenshot (Kibana 9.6.0). DriftGuard writes its events with the field names of the Elastic Common Schema, so Elasticsearch accepts them without a translation. The query `event.kind:alert` finds the 7 alerts. `event.severity` is 99, the risk score of Elastic for critical. The other columns are the rule, the resource and the change. | [picture](32_kibana.png)<br>[text](32_kibana.log) |
| 33 | **The steps of both GitHub pipelines, in Ubuntu.** `actionlint` finds no error in the two workflow files. Then each workflow gets a new Ubuntu 24.04 container and a fresh copy of the code, like a new machine of GitHub. The 7 steps of `gate.yml` and the 3 steps of `drift.yml` pass. This was recorded before the project was online: the [Actions page](https://github.com/Saifeddin0Nairi/DriftGuard-IaC-project/actions) shows the runs on GitHub itself. | [picture](33_workflow_steps.png)<br>[text](33_workflow_steps.log) |

## Tests

| | What it shows | Output |
|---|---|---|
| 38 | **Unit tests.** 413 tests pass in 20 seconds. One is skipped on Windows only, because Windows asks for a special right to make a symbolic link. | [picture](38_unit_tests.png)<br>[text](38_unit_tests.log) |
| 39 | **The final check before the upload.** One command runs twelve checks: the unit tests, the gate, the 55 attacks, the whole story, the git history without a secret, the report, this evidence and the state of git. All of them pass, in 214 seconds. "There is no git remote" was a rule for the time before the upload. In a copy from GitHub this check fails, because a copy always has a remote. | [picture](39_final_check.png)<br>[text](39_final_check.log) |

## The figures of the report

Seven of these pictures are figures of the [report](../report/DriftGuard_Report_v3.pdf). This is how to read them.

### Figure 4. A first deployment, in two steps

![Output of driftguard deploy: gate passed, two resources wait, 13 resources deployed](09_deploy.png)

- **Gate: PASSED.** `driftguard deploy` always starts with a scan of the code.
- **Terraform does not know every value yet.** Two policies contain the ARN of the bucket, and the bucket does not exist yet.
  In the plan, their whole text is "known after apply", so a dangerous right in them would be invisible. DriftGuard deploys
  the other resources first, makes a new plan, and checks the two policies before they are created.
- **deployed.** The 13 resources of the lab: the network, three security groups, the bucket with its protections, and the
  role with its rights.
- **DEPLOYED.** The address `127.0.0.1` is this computer. The baseline of recording 17 is stored too.

### Figure 7. The unsafe example is blocked

![Output of driftguard scan examples/unsafe: 13 unsafe settings](03_scan_unsafe.png)

- **CHECK** is the rule, **WHERE** is the file and the line to correct, and **WHY IT IS BLOCKED** is the reason in plain words.
- `CKV_AWS_24` and `CKV_AWS_25`: SSH and Remote Desktop are open to `0.0.0.0/0`.
- `CKV2_AWS_6`, `CKV_AWS_53` to `56` and `CKV_AWS_70`: the public access block is switched off, and the policy of the bucket
  gives the files to anyone.
- `CKV_AWS_62` and `CKV_AWS_60`: a policy with every right, and a role that any AWS account can use.
- The three Ansible checks: a download without encryption and without a check of the certificate, and a package without a check
  of its signature. Somebody on the network could replace the file.
- **BLOCKED** is the result. The exit code 1 stops the pipeline. The 17 other results are advice and do not block.

### Figure 9. Without an approval, nothing is repaired

![Output of driftguard repair: refused, the incident is not approved](22_repair_refused.png)

- DriftGuard reads the incident before it starts Terraform. That is why the refusal comes after 0.4 seconds, and nothing is
  written in the cloud.
- The word "approved" would not be enough. The fingerprint of the approval must also be the one of the changes in the incident.
- The refusal is written in the events file, and the dashboard counts it (figure 12).

### Figure 10. The workflow in n8n

![The workflow in the editor of n8n, in three parts: receive, decide, answer](18_n8n_canvas.png)

1. **Receive.** The webhook only accepts a request with the secret header. Then "Is it a DriftGuard alert?" checks that there
   is an incident number and at least one finding.
2. **Decide.** "How serious?" reads the severity and chooses one of four ways. Each way sets the decision, the priority and
   the time to answer: 15 minutes for critical, 4 hours for high. Everything unknown goes to "Refuse the request" (HTTP 400).
3. **Answer.** "Write the ticket" makes the text and uses the number of the execution as ticket number. "Send the decision
   back" puts it in the same HTTP answer.

The red mark on the first node means that the exported file contains no credential. `driftguard soar install` adds it.

### Figure 11. The locks, and the real traffic

![Output of the test of the locks: every attempt to leave the computer is refused](12_local_only.png)

1. **DriftGuard with a real AWS address.** `deploy`, `detect` and `lab destroy` refuse to start.
2. **Terraform without DriftGuard.** A rule in `variables.tf` refuses the same address, so this lock also works alone.
3. **The real traffic.** During a normal check, the AWS provider sends 39 requests. All of them go to `127.0.0.1:5000`, the
   local emulator.
4. **A mistake in the code.** The local address of S3 is left out on purpose. The provider then looks for the real S3, but its
   requests must go through a proxy address on this computer where nothing listens. They stop there.
5. **Code that tries to leave.** Six ways, such as a second provider, a program or a state in another cloud. DriftGuard reads
   the code first and refuses all six before Terraform starts.

### Figure 12. The dashboard

![The dashboard: 13 checks, 7 alerts, 1 open incident, 1 refused repair](31_dashboard.png)

- `driftguard dashboard` makes this page from the events and the incidents. It is one local HTML file, without a server.
- **Top right:** the last result and its time.
- **Every check, oldest first:** one block for each check. The clean ones are shown too, so a detector that stopped working is
  not mistaken for a safe lab.
- **Alerts by rule:** how often each rule of `severity.yml` was the reason.
- **Incidents:** what changed, the status, the ticket of n8n and the person who approved. INC-0002 is the case of recording 26.
  It was closed only when the change was gone.

The report shows the upper part of this picture.

### Figure 14. What the analyst reads

![Output of driftguard detect: critical, tcp 22 from 0.0.0.0/0, answer of n8n and next step](20_alert_to_n8n.png)

- **rule** and **change:** which rule of `severity.yml` matched, and exactly what was added.
- **why:** the danger in plain words, so the analyst does not have to know the rule.
- **repair:** if Terraform can restore the version of the code.
- **n8n answered:** the decision, the priority and the ticket. P1 means an answer within 15 minutes.
- **Next step for a human:** the command to approve the repair. DriftGuard never repairs by itself.

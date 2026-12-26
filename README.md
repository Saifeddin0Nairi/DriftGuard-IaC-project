# DriftGuard

**Scan before deploy, watch after deploy.**

DriftGuard protects infrastructure that is written as code at two moments:

1. **Before deployment**, it scans the Terraform and Ansible code and blocks unsafe settings and leaked secrets.
2. **After deployment**, it compares the real infrastructure with the Terraform code. When somebody changes
   something by hand, it scores the change, sends an alert to n8n, and restores the safe version after a human
   approves.

Everything runs on one computer with a local AWS emulator ([Moto](https://docs.getmoto.org/)). No AWS account
is needed, and DriftGuard refuses to work with a real one.

```mermaid
flowchart TB
    subgraph before [Before deployment]
        direction LR
        Dev([Developer]) -->|code| Gate[Gate]
        Gate -->|blocked| Dev
    end
    subgraph lab [The lab]
        direction LR
        TF[Terraform] -->|deploy| Cloud[(AWS emulator)]
        Admin([Manual change]) -->|console| Cloud
    end
    subgraph after [After deployment]
        direction LR
        Human([Approver]) -->|approval| Inc
        Det[Detector] -->|drift| Inc[Incident]
        Inc -->|alert| N8N[n8n]
        N8N -->|decision, ticket| Inc
        Det -->|events| Log[(Events file)]
    end
    before -->|safe code| lab
    lab -->|expected and real settings| after
    after -->|repair| lab
    classDef own fill:#6741d9,stroke:#6741d9,color:#ffffff
    class Gate,Det,Inc own
    classDef area fill:transparent,stroke:#8a63d2
    class before,lab,after area
```

The purple boxes are DriftGuard. The others are the tools it works with, and people.

## Quick start

You need Python 3.10 or newer, on Windows or Linux (x86-64), and about 2.5 GB of free disk for the tools. Docker is
optional. On Windows, use a folder with a short path (less than 90 characters).

```
python tools/bootstrap.py       # installs the pinned tools in .tools/, no admin rights
python tools/story.py           # plays the whole story below, from zero (2 to 4 minutes)
python tools/gate_attacks.py    # attacks DriftGuard in 55 ways, every attack must be stopped (2 minutes)
```

To use the commands one by one, first put them on the PATH of your terminal, then follow the story:

- Windows (PowerShell): `$env:PATH = "$PWD\.tools\venv\Scripts;$env:PATH"`
- Linux: `source .tools/venv/bin/activate`

| Step | Command | Result |
|---|---|---|
| Start the local cloud | `driftguard lab up` | Moto on `127.0.0.1:5000` |
| Safe code passes the gate and is deployed | `driftguard deploy` | exit code 0 |
| First check | `driftguard detect` | `CLEAN`, exit code 0 |
| Somebody opens SSH to the internet by hand | `python tools/manual_change.py open-ssh` | |
| The next check finds it | `driftguard detect` | `CRITICAL`, alert to n8n, exit code 2 |
| Nothing happens without a human | `driftguard repair INC-0001` | `REFUSED`, exit code 1 |
| A human approves | `driftguard approve INC-0001` | |
| Terraform restores the safe rule | `driftguard repair INC-0001` | `REPAIRED` |
| Check again | `driftguard detect` | `CLEAN`, exit code 0 |

If the team wants to keep a manual change, a human can accept it instead:
`driftguard accept INC-0001 --reason "..."`. The change must then be written in the code. Until then,
`driftguard deploy` refuses to undo it.

`driftguard watch --every 5m` repeats the check. `driftguard detect` has four possible answers: clean (0),
drift (2), code not deployed (3), lab not running (4).

## Results

Lab results, measured on one computer with a local AWS emulator ([metrics.json](results/metrics.json)). They are
not promises for a real account.

| Measure | Median | Maximum | Runs |
|---|---|---|---|
| From the manual change to the alert, one check every 30 s | 21.1 s | 32.6 s | 10 |
| One check of the lab | 11.9 s | 19.9 s | 13 |
| Scan before deployment | 4.1 s | 4.1 s | 5 |

The slowest check was the one inside the first deployment: it also prepares Terraform.

| Test | Result |
|---|---|
| Unsafe example | Blocked, 13 problems with their reason |
| 55 attacks on the gate and on the deployment | All stopped. 41 of them worked on the version in which they were found |
| Leaked key in a temporary copy | Blocked, and the key is never printed |
| Ten checks without any change | No false alert |
| SSH opened to 0.0.0.0/0 by hand | Found, critical |
| Public bucket, changed IAM policy, hidden security group | All found |
| Repair without approval | Refused, checked in the cloud itself |
| Whole story from zero, with the author's own n8n | Passed three times |

Every result is recorded in the folder [`evidence`](evidence/README.md), with its command, output, exit code and picture,
and an explanation of how it works.

## What is in the repository

| Folder | Content |
|---|---|
| [`src/driftguard`](src/driftguard) | The tool: gate, detector, rules, incidents, repair, n8n client, dashboard |
| [`lab`](lab) | The safe Terraform and Ansible code |
| [`examples/unsafe`](examples/unsafe) | Unsafe code that the gate must block |
| [`rules`](rules) | [`gate.yml`](rules/gate.yml): what blocks a deployment. [`severity.yml`](rules/severity.yml): 18 severity rules. Seven of them judge the code, the final plan and the real cloud |
| [`soar`](soar) | The n8n workflow, without any credential |
| [`tools`](tools) | Installation, tests of the whole story, measures, evidence, report |
| [`evidence`](evidence/README.md) | 40 recordings of real outputs, each one explained. [`INDEX.md`](evidence/INDEX.md) has their SHA-256 |
| [`report`](report/DriftGuard_Report_v3.pdf) | The report in PDF (18 pages) and its LaTeX source |
| [`docs/IMPACT.md`](docs/IMPACT.md) | Two pages for a manager |

## Connect n8n, Vault and Elasticsearch

All three are optional.

- **n8n.** Copy `.env.example` to `.env`, write the address and an API key, then run `driftguard soar install`. It
  creates one workflow and one credential whose names start with "DriftGuard", and changes nothing else in n8n. It also
  writes the secret of the webhook in `.env`. A second installation replaces the workflow, also your own changes in it.
  [`soar/README.md`](soar/README.md) lists the 8 rights that the key needs, and explains how to import
  [the workflow](soar/driftguard-alert.workflow.json) by hand.
- **Vault.** Set `DRIFTGUARD_VAULT_URL` and `DRIFTGUARD_VAULT_TOKEN`. The secret is read from the field `value` of
  `secret/data/driftguard/webhook` (KV version 2). `python tools/vault_demo.py` shows a change of the
  secret without any change in the code.
- **Elasticsearch and Kibana.** `python tools/siem_demo.py up` loads the events. They already use the field names of the
  Elastic Common Schema.

Without them, `driftguard dashboard --open` makes a local web page from the same events.

The API key, the Vault token and the alerts are never sent without HTTPS to another computer, and they never follow a
redirect. If n8n runs in a virtual machine, forward its port to `127.0.0.1`.

## Four locks against a real AWS account

1. DriftGuard refuses every address that is not on this computer.
2. The Terraform code contains the same rule, so plain `terraform apply` refuses too. Its keys are fake, so a real AWS
   profile on the computer is never used.
3. Terraform sends all other traffic to an address where nothing listens. Only the installation of the AWS provider
   (`terraform init`) uses the internet.
4. The code itself is read before Terraform starts. A second provider, a program in the code (`provisioner` or
   `terraform.d`), another place for the state, or a module from the internet is refused. The plan is checked again
   before anything is written.

`python tools/local_only_test.py` tests the four locks and lists every host that the AWS provider contacts during a check.

## Limits

- It works only with a local AWS emulator, on purpose. AWS can behave differently.
- On GitHub, the workflow "Gate" passed on 26 December 2026. "Drift story" had not run there on that day: its steps
  passed in a local Ubuntu container. The [Actions page](https://github.com/Saifeddin0Nairi/DriftGuard-IaC-project/actions)
  shows the latest runs.
- The n8n workflow was tested on two servers with the same version (2.44.7): a throwaway container, and the author's own
  n8n, where `driftguard soar install` added it with the API.
- The gate knows many tricks, but not all. Secrets are found by their form or by their name: a password in a setting with
  an unusual name can pass. Archives and pictures are not read. For Ansible, only `.yml` and `.yaml` files are read, and
  only downloads and packages are checked, not the SSH settings of a server.
- `driftguard scan` reads the code only. A value that Terraform must calculate, for example in a `dynamic` block, is shown
  as "not visible in the code". `driftguard deploy` checks it in the final plan, before the resource exists.
- Resources made by hand are found for five types: networks, security groups, buckets, roles and users, in one region.
- Ansible code is only scanned. DriftGuard does not look inside the servers.
- The n8n workflow writes the text of a ticket and gives a priority. It does not contact anybody yet.
- A change is seen at the next check, not at once. DriftGuard says what changed, but not who did it.
- Terraform can only restore what is in the code. DriftGuard says clearly when a human must finish.
- The approval is a line in a local file, and everybody can write any name in it. A company needs its own login and a
  signed approval.
- The AWS provider stays at 6.22.1, because newer versions contact a service that cannot be local.

## For the author

`python tools/bootstrap.py --dev` also installs the tools for the evidence images and the report.
`python tools/final_check.py` checks the whole project before the upload. In a copy from GitHub, its check "there is no git
remote" fails, because a copy always has one.

## Author and licence

Saif Eddin Nairi, cybersecurity engineering student, EPI Digital School, Sousse. [MIT licence](LICENSE).

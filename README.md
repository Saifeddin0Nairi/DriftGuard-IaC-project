# DriftGuard

**Scan before deploy, watch after deploy.**

DriftGuard protects infrastructure that is written as code (Terraform and Ansible) at two moments:

1. **Before deployment**, it scans the code and blocks unsafe settings and leaked secrets.
2. **After deployment**, it compares the real infrastructure with the code. When somebody changes something
   by hand, it scores the change, alerts the SOC through n8n, and restores the safe version after a human
   approves.

Everything runs on one computer with a local AWS emulator ([Moto](https://docs.getmoto.org/)). No AWS account
is needed, and DriftGuard refuses to work with a real one.

```mermaid
flowchart LR
    Dev([Developer]) -->|code| Gate[Gate]
    Gate -->|safe code| TF[Terraform]
    Gate -->|blocked| Dev
    TF -->|deploy| Cloud[(AWS emulator)]
    Admin([Manual change]) -->|console| Cloud
    Cloud -->|real settings| Det[Detector]
    TF -->|expected settings| Det
    Det -->|events| Log[(Events file)]
    Det -->|alert| N8N[n8n]
    N8N -->|decision, ticket| Inc[Incident]
    Human([Approver]) -->|approval| Inc
    Inc -->|repair| TF
```

## Quick start

You need Python 3.10 or newer, on Windows or Linux (x86-64). Docker is optional.

```
python tools/bootstrap.py       # installs the pinned tools in .tools/, no admin rights
python tools/story.py           # plays the whole story below, from zero, in about 2 minutes
python tools/final_check.py     # checks everything (needs: python tools/bootstrap.py --dev)
```

To use the commands one by one, open the environment (`.tools\venv\Scripts\activate` on Windows,
`source .tools/venv/bin/activate` on Linux) and follow the story:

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

`driftguard watch --every 5m` repeats the check. `driftguard detect` has four possible answers: clean (0),
drift (2), code not deployed (3), lab not running (4).

## Results

Lab results, measured on one computer with a local AWS emulator ([metrics.json](results/metrics.json)). They are
not promises for a real account.

| Measure | Median | Maximum | Runs |
|---|---|---|---|
| From the manual change to the alert, one check every 30 s | 22.0 s | 30.3 s | 10 |
| One check of the lab | 11.8 s | 12.0 s | 12 |
| Scan before deployment | 6.9 s | 7.0 s | 5 |

| Test | Result |
|---|---|
| Unsafe example | Blocked, 13 problems with their reason |
| Leaked key in a temporary copy | Blocked, and the key is never printed |
| Ten checks without any change | No false alert |
| SSH opened to 0.0.0.0/0 by hand | Found, critical |
| Public bucket, changed IAM policy, hidden security group | All found |
| Repair without approval | Refused, checked in the cloud itself |
| Whole story from zero | Passed twice |

Every result has its command, output, exit code and image in the [evidence index](evidence/INDEX.md).

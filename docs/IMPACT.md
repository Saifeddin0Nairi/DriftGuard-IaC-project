# What DriftGuard changes in a company

This page is for a manager. No technical knowledge is needed.

## The problem, with an example

Your company writes its cloud settings in files, like a recipe. Computers read the recipe and build the
servers, the networks and the access rights. Before a change, colleagues read the recipe and approve it.

On Friday evening an administrator repairs a server from home. To connect, they open a door in the firewall
to the whole internet, "for ten minutes". The repair works, and the door is forgotten. On Monday the recipe
still says "door closed", so everybody believes that it is closed.

This gap between the recipe and reality is called **drift**. The opposite problem also exists: a mistake in
the recipe itself, or a password written in it, that nobody notices before it is used.

These are common problems:

- 28.65 million new secrets were found in public GitHub commits in 2025, 34% more than the year before
  ([GitGuardian](https://blog.gitguardian.com/the-state-of-secrets-sprawl-2026/)).
- "Misconfiguration and inadequate change control" is the first subject in the list of top cloud threats of
  the [Cloud Security Alliance](https://cloudsecurityalliance.org/artifacts/top-threats-to-cloud-computing-2024).
- In cloud accounts of third parties, half of the weak passwords and wrong permissions still needed almost
  eight months to be fixed ([Verizon, 2026](https://www.verizon.com/business/resources/executivebriefs/2026-dbir-executive-summary.pdf)).

DriftGuard checks the recipe before it is used, and then checks regularly that reality still follows it.

## Who gains what

| Person | Gain |
|---|---|
| DevOps engineer | Knows in seconds if the code can be deployed, and why not |
| SOC analyst | Receives a severity, a reason and the text of a ticket, not a list of technical differences |
| Security manager (CISO) | Has a regular answer to "is our cloud still what we approved?" |
| Auditor | Can read what changed, when it was seen, who approved the repair, and the result |

## Before and after

| Situation | Without DriftGuard | With DriftGuard |
|---|---|---|
| Unsafe line in the code | Found in a review, if somebody notices it | Blocked before deployment, with the reason |
| Secret in the code | Can stay for years | Blocked before deployment, if its form or its name is known |
| Door opened by hand | Found by chance, by an audit, or by an attacker | Alert after the next check |
| Repair | By hand, often without a trace | Approved by a person, limited to the change, verified, recorded |

**Lab results** (one computer, a small test cloud, one check every 30 seconds): the alert came
17.6 seconds after the manual change in the median case, and 22.2 seconds in the worst of 10 runs. The
scan before deployment took 7.3 seconds (median). A real company will have other numbers.

## Risks that become smaller

- A server, a file store or an access right that is open to everybody without anyone knowing.
- An attacker who changes the firewall or adds rights to keep access.
- A secret that is published with the code.
- A repair done in a hurry that breaks something else, because nobody approved it.
- Files that are quietly copied to an account that nobody approved.

DriftGuard does not remove these risks. It makes them visible earlier.

## Indicators to follow

| Indicator | Why it is useful | Direction |
|---|---|---|
| Time from a manual change to the alert | Shows how long a mistake can stay hidden | Down |
| Time from the alert to the verified repair | Shows if the team can react | Down |
| Manual changes per month | Shows if people follow the process | Down |
| Part of the cloud that is described in code | What is not in the code cannot be compared | Up |
| Deployments blocked by the gate, by reason | Shows which training the developers need | First up, then down |
| False alerts per month | Too many false alerts make people stop reading | Near zero |

## Related controls of ISO/IEC 27001:2022

A tool does not make a company compliant, but it helps to apply controls and to show proof. Numbers and
titles were checked in the [list of ISMS.online](https://www.isms.online/iso-27001/annex-a-2022/).

| Control | Title | Help from DriftGuard |
|---|---|---|
| A.5.17 | Authentication information | Known forms of secrets are kept out of the code |
| A.5.23 | Information security for use of cloud services | Cloud settings are written, reviewed and checked |
| A.5.26 | Response to information security incidents | Each manual change becomes an incident with clear steps |
| A.8.9 | Configuration management | The real configuration is compared with the approved one |
| A.8.15 | Logging | Checks, alerts, approvals and repairs are recorded |
| A.8.16 | Monitoring activities | The infrastructure is checked at a regular interval |
| A.8.28 | Secure coding | Unsafe code is blocked before deployment |
| A.8.32 | Change management | A change outside the process is found, and its repair is approved |

## Steps to adopt it on a real AWS account

1. **Observe the code.** Run the gate in the pipeline, but only report. Agree on the list of blocking checks.
2. **Block.** Let the gate stop unsafe deployments.
3. **Observe the cloud.** Create a separate test account. Give the detector read-only rights. Store the
   Terraform state in a shared, encrypted place with a lock.
4. **Alert the SOC.** Send the alerts to the real SOC tool, and add an e-mail or chat message: today the workflow only
   answers. Adjust the severity rules with the analysts.
5. **Repair with approval.** Only now give the right to write, to a separate role, for the approved repair only.
   Connect the approval to the company login.
6. **Extend.** Move to production, one team at a time.

DriftGuard refuses real accounts today, on purpose. Step 3 needs a change in the code and a new security review.

## Costs and limits

- **Licences.** The lab uses tools that can be downloaded for free, but they are not all open source. Before commercial
  use, check the licence of each one, above all Terraform, Vault, n8n, Elasticsearch and Kibana.
- **Work.** The largest cost is time: writing existing resources as code, choosing the rules with the teams, and
  answering the alerts.
- **Running.** One small server for the checks, plus the SOC tool that the company already has.
- **Limits.** A change is seen at the next check, not at once. DriftGuard says what changed, but not who did it: the
  activity log of the cloud (CloudTrail) must answer this question. Only what is in the code can be repaired. All tests
  used a local emulator, not a real AWS account. Ansible code is only scanned: DriftGuard does not look inside the servers.

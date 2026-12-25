# The n8n workflow

`driftguard-alert.workflow.json` was tested with n8n 2.44.7. It contains no credential.

```mermaid
flowchart LR
    A[Receive the alert] --> B{Is it a DriftGuard alert?}
    B -->|yes| C{How serious?}
    B -->|no| R[Refuse the request]
    C -->|critical| D[Approve now, P1]
    C -->|high| E[Approve today, P2]
    C -->|medium| F[Open a ticket, P3]
    C -->|low| G[Only write it down, P4]
    C -->|unknown| R
    D & E & F & G --> H[Write the ticket] --> I[Send the decision back]
```

## Install it with the API

1. In n8n: Settings > n8n API > Create API key. Choose "Custom" and tick only these 8 rights:
   - `workflow:create`, `workflow:list`, `workflow:update`, `workflow:activate`
   - `credential:create`, `credential:list`, `credential:update`
   - `execution:read`
2. Write the address and the key in `.env` (see `.env.example`). An address without HTTPS is refused if it is not on
   this computer.
3. Run `driftguard soar install`. Run it again after a new version: it replaces the workflow, so keep your own nodes in a
   copy with another name.

The alerts do not use this key: they use the secret of the webhook. The key is only needed for the installation and for
`driftguard soar show`, so it can have a short life.

## Install it by hand

1. In n8n: Workflows > Import from file, and choose `driftguard-alert.workflow.json`.
2. Open the node "Receive the alert" and create a "Header Auth" credential. Name: `X-DriftGuard-Token`. Value: a long
   random text.
3. Write the same text in `.env` as `DRIFTGUARD_WEBHOOK_SECRET`.
4. Publish the workflow.

The workflow does not contact anybody yet. To reach the team, add an e-mail or chat node after "Write the ticket".

A request without the right header receives HTTP 403. n8n sends its decision in the same answer, so it never has to
contact the computer of DriftGuard.

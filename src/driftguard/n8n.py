"""Install the workflow in n8n with its public API, and read what a run really did.

Only workflows and credentials whose name starts with "DriftGuard" are created or updated.
Everything else in n8n is never changed.
"""
from __future__ import annotations

import json
import secrets
from pathlib import Path

import requests

from .settings import ROOT, DriftGuardError, Settings, private_channel
from .soar import HEADER
from .vault import webhook_secret

PREFIX = "DriftGuard"
WORKFLOW_FILE = ROOT / "soar" / "driftguard-alert.workflow.json"
CREDENTIAL = "DriftGuard webhook secret"


class N8n:
    def __init__(self, settings: Settings):
        if not settings.n8n_url or not settings.n8n_api_key:
            raise DriftGuardError("N8N_URL and N8N_API_KEY are not set in .env (n8n: Settings > n8n API)")
        self.url = f"{private_channel(settings.n8n_url)}/api/v1"
        self.session = requests.Session()
        self.session.trust_env = False
        self.session.headers["X-N8N-API-KEY"] = settings.n8n_api_key

    def call(self, method: str, path: str, **more) -> dict:
        try:
            reply = self.session.request(method, self.url + path, timeout=30, allow_redirects=False, **more)
        except requests.RequestException as error:
            raise DriftGuardError(f"n8n does not answer ({type(error).__name__})") from error
        if reply.status_code >= 300:  # a redirect too: the key must not follow it to another computer
            raise DriftGuardError(f"n8n refused {method} {path}: HTTP {reply.status_code}\n{reply.text[:200]}")
        try:
            return reply.json()
        except ValueError as error:
            raise DriftGuardError(f"n8n answered something that is not JSON to {method} {path}") from error

    def find(self, path: str, name: str) -> str | None:
        """Identifier of the item with exactly this name."""
        cursor = None
        while True:
            page = self.call("GET", path, params={"limit": 100, **({"cursor": cursor} if cursor else {})})
            for item in page["data"]:
                if item["name"] == name and not item.get("isArchived"):
                    return item["id"]
            cursor = page.get("nextCursor")
            if not cursor:
                return None

    def save(self, path: str, content: dict, update: str) -> tuple[str, str]:
        """Create the item, or update the one with the same name. Returns (id, what was done)."""
        if not content["name"].startswith(PREFIX):
            raise DriftGuardError(f"REFUSED: \"{content['name']}\" does not belong to DriftGuard")
        if known := self.find(path, content["name"]):
            self.call(update, f"{path}/{known}", json=content)
            return known, "updated"
        return self.call("POST", path, json=content)["id"], "created"


def install(settings: Settings) -> list[str]:
    """Create or update the credential and the workflow, then publish the workflow."""
    n8n = N8n(settings)
    done = []
    if settings.vault_url or settings.webhook_secret:
        secret = webhook_secret(settings)
    else:
        secret = secrets.token_hex(24)
        save_in_env(settings.root / ".env", "DRIFTGUARD_WEBHOOK_SECRET", secret)
        done.append("a random webhook secret was written in .env")
    credential, what = n8n.save("/credentials", {
        "name": CREDENTIAL, "type": "httpHeaderAuth", "data": {"name": HEADER, "value": secret}}, "PATCH")
    done.append(f"credential \"{CREDENTIAL}\" {what}")
    content = json.loads(WORKFLOW_FILE.read_text("utf-8"))
    workflow = {key: content[key] for key in ("name", "nodes", "connections", "settings")}
    for node in workflow["nodes"]:
        if node["type"] == "n8n-nodes-base.webhook":
            node["credentials"] = {"httpHeaderAuth": {"id": credential, "name": CREDENTIAL}}
    identity, what = n8n.save("/workflows", workflow, "PUT")
    done.append(f"workflow \"{workflow['name']}\" {what} (id {identity})")
    n8n.call("POST", f"/workflows/{identity}/publish", json={})
    done.append("workflow published: the webhook is active")
    return done


def save_in_env(path: Path, key: str, value: str) -> None:
    """Change one line of .env and keep the others."""
    lines = path.read_text("utf-8-sig").splitlines() if path.exists() else []
    lines = [line for line in lines if not line.startswith(f"{key}=")] + [f"{key}={value}"]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def read_execution(settings: Settings, ticket: str) -> dict:
    """The execution behind a ticket: N8N-12 is execution 12."""
    number = ticket.rpartition("-")[2]
    if not ticket.startswith("N8N-") or not number.isdigit():
        raise DriftGuardError(f"The ticket {ticket or '(none)'} does not come from n8n")
    return N8n(settings).call("GET", f"/executions/{number}", params={"includeData": "true"})


def describe_execution(execution: dict) -> list[str]:
    """Which nodes ran, in which order, and what the last ones produced."""
    runs = execution["data"]["resultData"]["runData"]
    steps = sorted(((run[0]["startTime"], run[0].get("executionIndex", 0), name, run[0]) for name, run in runs.items()),
                   key=lambda step: step[:2])
    lines = [f"n8n execution {execution['id']}: {execution['status']}, started {str(execution['startedAt'])[:19]}"]
    for number, (_, _, name, run) in enumerate(steps, 1):
        lines.append(f"  {number}. {name:<28}{run.get('executionStatus', '')} ({run['executionTime']} ms)")
    for _, _, name, run in steps:
        outputs = [item["json"] for output in run.get("data", {}).get("main", []) for item in output or []]
        if name == "Receive the alert" and outputs:
            body = outputs[0]["body"]
            lines.append(f"  received: {body['incident']}, {body['severity']}, {body['findings'][0]['change']}")
        if name == "Write the ticket" and outputs:
            lines.append(f"  decided:  {outputs[0]['decision']}, {outputs[0]['priority']}, ticket {outputs[0]['ticket']}")
    return lines

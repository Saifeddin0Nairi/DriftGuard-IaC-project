"""Send an alert to n8n and read its decision in the same answer.

The computer calls n8n, never the opposite. So the virtual machine of n8n does not need to
reach this computer, and no port has to be opened here.
"""
from __future__ import annotations

import requests

from .incidents import OPEN
from .settings import DriftGuardError, Settings, private_channel
from .vault import webhook_secret

HEADER = "X-DriftGuard-Token"
ANSWER = ("engine", "ticket", "decision", "priority", "text")


def alert_body(incident: dict) -> dict:
    """Only what the SOC needs. The complete old and new values stay on this computer, and the short
    text "change" never contains a value that can be a secret (see describe() in rules.py)."""
    keep = ("rule", "title", "severity", "resource", "change", "reason", "technique", "repairable")
    late = "" if incident["status"] in OPEN else "Late message, this incident is already closed. "
    return {"incident": incident["id"], "severity": incident["severity"], "detected_at": incident["detected_at"],
            "status": incident["status"],
            "findings": [{**{key: finding[key] for key in keep}, "title": late + finding["title"]} for finding in incident["findings"]]}


def send_alert(settings: Settings, incident: dict) -> dict:
    """Returns the decision of n8n. Raises DriftGuardError when n8n did not take the alert."""
    if not settings.webhook_url:
        raise DriftGuardError("no webhook address (N8N_URL is not set in .env)")
    private_channel(settings.webhook_url)
    session = requests.Session()
    session.trust_env = False
    try:
        reply = session.post(settings.webhook_url, json=alert_body(incident), timeout=20,
                             headers={HEADER: webhook_secret(settings)}, allow_redirects=False)
    except requests.RequestException as error:
        raise DriftGuardError(f"n8n does not answer ({type(error).__name__})") from error
    if reply.status_code in (401, 403):
        raise DriftGuardError("n8n refused the secret header")
    if reply.status_code != 200:
        raise DriftGuardError(f"n8n answered HTTP {reply.status_code}. Is the workflow active?")
    try:
        ticket = {key: str(reply.json()[key]) for key in ANSWER}
    except (ValueError, KeyError, TypeError) as error:
        raise DriftGuardError("n8n answered something that is not a decision") from error
    return ticket

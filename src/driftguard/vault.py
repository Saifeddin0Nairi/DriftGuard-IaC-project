"""Where the webhook secret comes from: HashiCorp Vault if it is configured, else .env."""
from __future__ import annotations

import requests

from .settings import DriftGuardError, Settings, private_channel

SECRET_PATH = "secret/data/driftguard/webhook"


def webhook_secret(settings: Settings) -> str:
    if settings.vault_url:
        return read_from_vault(settings)
    if not settings.webhook_secret:
        raise DriftGuardError("the webhook secret is not set (DRIFTGUARD_WEBHOOK_SECRET)")
    return settings.webhook_secret


def read_from_vault(settings: Settings) -> str:
    """Read the secret each time it is needed, so a new secret works without a restart."""
    private_channel(settings.vault_url)
    session = requests.Session()
    session.trust_env = False
    try:
        reply = session.get(f"{settings.vault_url}/v1/{SECRET_PATH}", timeout=10, allow_redirects=False,
                            headers={"X-Vault-Token": settings.vault_token})
    except requests.RequestException as error:
        raise DriftGuardError(f"Vault does not answer ({type(error).__name__})") from error
    if reply.status_code != 200:
        raise DriftGuardError(f"Vault refused to give the webhook secret (HTTP {reply.status_code})")
    try:
        return str(reply.json()["data"]["data"]["value"])
    except (ValueError, KeyError, TypeError) as error:
        raise DriftGuardError(f"Vault has no field \"value\" in {SECRET_PATH}") from error

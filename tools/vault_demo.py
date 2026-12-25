"""The webhook secret comes from Vault, and it can be changed without touching the code.

It starts a Vault development server in Docker (127.0.0.1 only, everything in memory), plays
the change of the secret, and deletes the server. The alert goes to the throwaway n8n if it
runs (tools/n8n_container_test.py --keep), else to the stand-in.
"""
from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import time
from dataclasses import replace

from common import ROOT, use_project_python

ADDRESS = "http://127.0.0.1:8201"
POLICY = 'path "secret/data/driftguard/webhook" { capabilities = ["read"] }'
INCIDENT = {"id": "INC-0001", "severity": "critical", "status": "waiting for approval", "detected_at": "2026-01-01T00:00:00Z", "findings": [{
    "rule": "DG-NET-01", "title": "Administration port open to the internet", "severity": "critical",
    "resource": "aws_security_group.admin", "change": "added tcp 22 from 0.0.0.0/0", "reason": "Vault demo",
    "technique": "T1686.001", "repairable": True}]}


def compose(*args: str, root_token: str = "") -> None:
    subprocess.run(["docker", "compose", "--profile", "vault", *args], cwd=ROOT, check=True, capture_output=True,
                   env={**os.environ, "VAULT_DEV_ROOT_TOKEN_ID": root_token, "VAULT_PORT": "8201"})


def main() -> int:
    import requests

    from driftguard.settings import DriftGuardError, load_settings
    from driftguard.soar import send_alert

    def vault(method: str, path: str, token: str, **body) -> requests.Response:
        return requests.request(method, f"{ADDRESS}/v1/{path}", json=body or None, headers={"X-Vault-Token": token}, timeout=10)

    root = secrets.token_hex(16)  # the administrator of this throwaway Vault, never printed
    compose("up", "-d", "vault", root_token=root)
    good = True

    def show(text: str, right: bool) -> None:
        nonlocal good
        good &= right
        print(f"   {text:<72}{'OK' if right else 'FAILED'}", flush=True)

    try:
        for _ in range(60):
            try:
                if requests.get(f"{ADDRESS}/v1/sys/health", timeout=2).status_code == 200:
                    break
            except requests.RequestException:
                pass
            time.sleep(0.5)

        first = load_settings()
        if (ROOT / "data" / "n8n-test.json").exists():  # the throwaway n8n is running, never the author's own n8n
            import n8n_container_test
            secret, change = first.webhook_secret, n8n_container_test.change_secret
            url = first.webhook_url
        else:
            import soar_stand_in
            secret = secrets.token_hex(24)
            server = soar_stand_in.start(0, secret)
            change, url = (lambda new: setattr(server, "secret", new)), f"http://127.0.0.1:{server.server_port}/webhook/driftguard-alert"

        print("1. An administrator prepares Vault")
        show("the webhook secret is stored in Vault",
             vault("POST", "secret/data/driftguard/webhook", root, data={"value": secret}).status_code == 200)
        show("a policy allows only one thing: read this secret",
             vault("PUT", "sys/policies/acl/driftguard-read", root, policy=POLICY).status_code == 204)
        token = vault("POST", "auth/token/create", root, policies=["driftguard-read"], no_default_policy=True,
                      ttl="1h", renewable=False).json()["auth"]["client_token"]
        show("DriftGuard receives a token for one hour, with this policy", bool(token))
        settings = replace(first, vault_url=ADDRESS, vault_token=token, webhook_secret="", webhook_url=url)

        def alert() -> str:
            try:
                ticket = send_alert(settings, INCIDENT)
                return f"{ticket['engine']}: {ticket['decision']}, {ticket['ticket']}"
            except DriftGuardError as error:
                return f"error: {error}"

        print("\n2. DriftGuard sends an alert. No secret is in its settings")
        answer = alert()
        show(f"answer: {answer}", "approval_required" in answer)

        print("\n3. What the token of DriftGuard cannot do")
        for text, reply in (
                ("change the secret", vault("POST", "secret/data/driftguard/webhook", token, data={"value": "x"})),
                ("read another secret", vault("GET", "secret/data/other", token)),
                ("create another token", vault("POST", "auth/token/create", token, ttl="1h"))):
            show(f"{text}: HTTP {reply.status_code}", reply.status_code == 403)

        print("\n4. The secret is changed (rotation)")
        new = secrets.token_hex(24)
        change(new)
        answer = alert()
        show(f"new secret only in n8n: {answer}", "refused the secret" in answer)
        vault("POST", "secret/data/driftguard/webhook", root, data={"value": new})
        answer = alert()
        show(f"new secret also in Vault: {answer}", "approval_required" in answer)
        state = ROOT / "data" / "n8n-test.json"
        if state.exists():  # keep the throwaway n8n usable for the next tests
            state.write_text(json.dumps({"url": url, "secret": new}), "utf-8")
    finally:
        compose("rm", "--stop", "--force", "vault")
    print("\nThe Vault container is deleted.")
    print("PASSED: the secret was changed, and no file of DriftGuard was modified" if good else "FAILED")
    return 0 if good else 1


if __name__ == "__main__":
    use_project_python()
    sys.exit(main())

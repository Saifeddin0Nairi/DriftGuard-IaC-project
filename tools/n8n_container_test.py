"""Test the workflow on a real n8n, in a throwaway container with the same version as the real server.

No account is created: the command line of n8n imports the workflow and a random secret. The
container listens on 127.0.0.1 only, and it is deleted at the end. Your own n8n is not touched.

    python tools/n8n_container_test.py           start, test the four decisions and the refusals, delete
    python tools/n8n_container_test.py --keep    leave it running and print its address (for the story)
    python tools/n8n_container_test.py --show INC-0001   what this n8n did for an incident
    python tools/n8n_container_test.py --preview the editor only, in preview mode: no account, nothing is saved
    python tools/n8n_container_test.py --stop    delete both containers
"""
from __future__ import annotations

import argparse
import json
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from common import ROOT, use_project_python

IMAGE = "n8nio/n8n:2.44.7@sha256:942bc274709f27f99f7c6024a785d8e8f75ac06838cabcba448abb8d9127ec7b"
NAME, PORT = "driftguard-n8n-test", 5679
PREVIEW, PREVIEW_PORT = "driftguard-n8n-preview", 5680
QUIET = ["-e", "N8N_DIAGNOSTICS_ENABLED=false", "-e", "N8N_VERSION_NOTIFICATIONS_ENABLED=false", "-e", "N8N_TEMPLATES_ENABLED=false"]
WORKFLOW = ROOT / "soar" / "driftguard-alert.workflow.json"
STATE = ROOT / "data" / "n8n-test.json"
START = ("n8n import:credentials --input=/import/credential.json && n8n import:workflow --input=/import/workflow.json "
         "&& n8n publish:workflow --id=driftguardtest01 && exec n8n start")


def docker(*args: str, check: bool = True) -> str:
    done = subprocess.run(["docker", *args], capture_output=True, text=True, encoding="utf-8", errors="replace")
    if check and done.returncode != 0:
        sys.exit(f"docker {args[0]} failed: {done.stderr.strip()[-600:]}")
    return done.stdout + done.stderr


def credential_for(secret: str) -> dict:
    return {"id": "driftguardcred01", "name": "DriftGuard webhook secret", "type": "httpHeaderAuth",
            "data": {"name": "X-DriftGuard-Token", "value": secret}}


def change_secret(secret: str) -> None:
    """Replace the secret in the running throwaway n8n."""
    with tempfile.TemporaryDirectory(dir=ROOT / "data" / "tmp", prefix="n8n-") as folder:
        file = Path(folder) / "new-credential.json"
        file.write_text(json.dumps([credential_for(secret)]), "utf-8")
        docker("cp", str(file), f"{NAME}:/tmp/new-credential.json")
    docker("exec", NAME, "n8n", "import:credentials", "--input=/tmp/new-credential.json")


def start(secret: str) -> str:
    """Returns the address of the webhook, when it is ready."""
    import requests

    docker("rm", "-f", NAME, check=False)
    workflow = json.loads(WORKFLOW.read_text("utf-8"))
    credential = credential_for(secret)
    for node in workflow["nodes"]:
        if node["type"].endswith(".webhook"):
            node["credentials"] = {"httpHeaderAuth": {"id": credential["id"], "name": credential["name"]}}
    parent = ROOT / "data" / "tmp"
    parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=parent, prefix="n8n-") as folder:
        (Path(folder) / "workflow.json").write_text(json.dumps({**workflow, "id": "driftguardtest01"}), "utf-8")
        (Path(folder) / "credential.json").write_text(json.dumps([credential]), "utf-8")
        docker("create", "--name", NAME, "-p", f"127.0.0.1:{PORT}:5678", "--memory", "1g", *QUIET,
               "--entrypoint", "sh", IMAGE, "-c", START)
        docker("cp", f"{folder}/.", f"{NAME}:/import")
    docker("start", NAME)
    url = f"http://127.0.0.1:{PORT}/webhook/driftguard-alert"
    for _ in range(90):
        time.sleep(1)
        try:  # 403 = the webhook exists and refuses a request without the secret
            if requests.post(url, json={}, timeout=3).status_code == 403:
                return url
        except requests.RequestException:
            pass
        if "true" not in docker("inspect", "-f", "{{.State.Running}}", NAME, check=False):
            break
    sys.exit("n8n did not start:\n" + docker("logs", "--tail", "25", NAME, check=False))


def preview() -> str:
    """Start the editor of n8n in preview mode. Returns the address of the empty canvas."""
    import requests

    docker("rm", "-f", PREVIEW, check=False)
    docker("run", "-d", "--name", PREVIEW, "-p", f"127.0.0.1:{PREVIEW_PORT}:5678", "--memory", "1g",
           "-e", "N8N_PREVIEW_MODE=true", *QUIET, IMAGE)
    for _ in range(90):
        time.sleep(1)
        try:
            if '"previewMode":true' in requests.get(f"http://127.0.0.1:{PREVIEW_PORT}/rest/settings", timeout=3).text:
                return f"http://127.0.0.1:{PREVIEW_PORT}/workflows/demo"
        except requests.RequestException:
            pass
    sys.exit("the preview of n8n did not start")


def contract(url: str, secret: str) -> bool:
    """The answers that DriftGuard expects. The same test works for n8n and for the stand-in."""
    import requests

    def alert(severity: str) -> dict:
        return {"incident": "INC-0001", "severity": severity, "detected_at": "2026-01-01T00:00:00Z", "findings": [
            {"title": "Test title", "severity": severity, "resource": "aws_security_group.admin", "change": "added tcp 22"}]}

    good = True
    cases = [("critical", alert("critical"), secret, 200, "approval_required", "P1"),
             ("high", alert("high"), secret, 200, "approval_required", "P2"),
             ("medium", alert("medium"), secret, 200, "ticket_only", "P3"),
             ("low", alert("low"), secret, 200, "log_only", "P4"),
             ("unknown severity", alert("purple"), secret, 400, "", ""),
             ("no finding", {**alert("high"), "findings": []}, secret, 400, "", ""),
             ("not an alert", {"hello": "world"}, secret, 400, "", ""),
             ("wrong secret", alert("critical"), "wrong", 403, "", ""),
             ("no secret", alert("critical"), None, 403, "", "")]
    print(f"{'ALERT':<18}{'HTTP':<6}{'DECISION':<20}{'PRIORITY':<10}{'TICKET':<10}")
    for name, body, token, status, decision, priority in cases:
        reply = requests.post(url, json=body, timeout=20, headers={"X-DriftGuard-Token": token} if token else {})
        try:
            answer = reply.json() if reply.status_code == 200 else {}
        except ValueError:
            answer = {}
        right = (reply.status_code, answer.get("decision", ""), answer.get("priority", "")) == (status, decision, priority)
        good &= right
        print(f"{name:<18}{reply.status_code:<6}{answer.get('decision', '-'):<20}{answer.get('priority', '-'):<10}"
              f"{answer.get('ticket', '-'):<10}{'OK' if right else 'FAILED'}")
    return good


def unflatten(text: str) -> dict:
    """n8n saves a run as a list where each text is the position of the real value ("flatted")."""
    parts = json.loads(text)

    def value(position: int):
        part = parts[position]
        if isinstance(part, dict):
            return {key: value(int(item)) if isinstance(item, str) else item for key, item in part.items()}
        if isinstance(part, list):
            return [value(int(item)) if isinstance(item, str) else item for item in part]
        return part

    return value(0)


def show(identity: str) -> None:
    """Read the run in the database of the throwaway n8n: without an account there is no API key."""
    import sqlite3

    from driftguard.incidents import Incidents
    from driftguard.n8n import describe_execution
    from driftguard.settings import load_settings

    ticket = Incidents(load_settings()).get(identity)["ticket"].get("ticket", "")
    if not ticket.startswith("N8N-"):
        sys.exit(f"{identity} has no ticket of n8n")
    with tempfile.TemporaryDirectory(dir=ROOT / "data" / "tmp", prefix="n8n-", ignore_cleanup_errors=True) as folder:
        for suffix in ("", "-wal", "-shm"):  # the last writes can still be in the -wal file
            docker("cp", f"{NAME}:/home/node/.n8n/database.sqlite{suffix}", folder, check=False)
        database = sqlite3.connect(Path(folder) / "database.sqlite")
        row = database.execute("select e.id, e.status, e.startedAt, d.data from execution_entity e join execution_data d "
                               "on d.executionId = e.id where e.id = ?", (ticket[4:],)).fetchone()
        database.close()
    execution = {"id": row[0], "status": row[1], "startedAt": row[2], "data": unflatten(row[3])}
    print("\n".join([f"{identity}, read in the database of the throwaway n8n", *describe_execution(execution)]))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--keep", action="store_true")
    parser.add_argument("--stop", action="store_true")
    parser.add_argument("--show", metavar="INCIDENT")
    parser.add_argument("--preview", action="store_true")
    args = parser.parse_args()
    if args.show:
        show(args.show)
        return 0
    if args.preview:
        print(f"The editor is ready on {preview()}")
        return 0
    if args.stop:
        docker("rm", "-f", NAME, PREVIEW, check=False)
        STATE.unlink(missing_ok=True)
        print("The throwaway n8n is deleted")
        return 0
    secret = secrets.token_hex(24)
    url = start(secret)
    version = docker("exec", NAME, "n8n", "--version").strip().splitlines()[-1]
    print(f"Real n8n {version} in a throwaway container, workflow \"{json.loads(WORKFLOW.read_text('utf-8'))['name']}\"\n")
    good = contract(url, secret)
    if args.keep:
        STATE.write_text(json.dumps({"url": url, "secret": secret}), "utf-8")
        print(f"\nStill running on {url}")
    else:
        docker("rm", "-f", NAME)
        print("\nThe container is deleted")
    print("PASSED: the workflow gives the four decisions and refuses the bad requests" if good else "FAILED")
    return 0 if good else 1


if __name__ == "__main__":
    use_project_python()
    sys.exit(main())

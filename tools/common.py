"""Shared by the scripts of tools/: paths, environment, and the right Python."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from bootstrap import BIN, EXE, ROOT, SCRIPTS, TOOLS, tool_env

VENV = TOOLS / "venv"
VENV_PYTHON = VENV / SCRIPTS / f"python{EXE}"


def project_env() -> dict[str, str]:
    """Environment where "driftguard", "terraform" and "gitleaks" are found in .tools/."""
    env = tool_env()
    env["PATH"] = os.pathsep.join([str(VENV / SCRIPTS), str(BIN), env.get("PATH", "")])
    test_server = ROOT / "data" / "n8n-test.json"
    if test_server.exists():  # the throwaway n8n of tools/n8n_container_test.py is running
        found = json.loads(test_server.read_text("utf-8"))
        env.update(DRIFTGUARD_WEBHOOK_URL=found["url"], DRIFTGUARD_WEBHOOK_SECRET=found["secret"])
    return env


def use_project_python() -> None:
    """Start the script again with the Python of .tools/venv when another one runs it."""
    if Path(sys.prefix).resolve() == VENV.resolve():
        os.environ.update(project_env())
        return
    if not VENV_PYTHON.exists():
        sys.exit("The tools are not installed yet. Run: python tools/bootstrap.py --dev")
    raise SystemExit(subprocess.run([str(VENV_PYTHON), *sys.argv], env=project_env()).returncode)


def empty_cloud():
    """A new, empty AWS emulator inside this Python program. Returns (server, address)."""
    import logging

    from moto.server import ThreadedMotoServer
    logging.getLogger("werkzeug").setLevel(logging.ERROR)  # one line per request is too much
    os.environ["MOTO_IAM_LOAD_MANAGED_POLICIES"] = "true"
    server = ThreadedMotoServer(ip_address="127.0.0.1", port=0, verbose=False)
    server.start()
    return server, f"http://127.0.0.1:{server.get_host_and_port()[1]}"


__all__ = ["empty_cloud", "BIN", "EXE", "ROOT", "SCRIPTS", "TOOLS", "VENV", "VENV_PYTHON", "project_env", "use_project_python"]
